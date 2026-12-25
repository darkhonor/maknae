//! Mutation preparation and the durable-intent gate. Every effect is a subject-side
//! attempt; its progress and completion are client reported.
use crate::conversation::{
    facts::{gather, ConversationFacts},
    record::ConversationRecord,
    store::ConversationStore,
};
use crate::sensitive_authz::{sensitive_match, sensitive_subtree_match, SensitiveMatch};
use crate::{
    blocking_guard::AUDIT_APPEND_TIMEOUT,
    handler::{build_authz_request, delegated_plan, discharge_plan, lexical_pregate, Stamp},
    uid_gate::{Busy, UidGate},
    MutationExchange,
};
use maknae_audit_append::{
    AuditEmit, AuditRecord, MutationAudit, MutationEffectKind, MutationEffectRecord,
    MutationOperation, MutationOrigin, MutationPhase, MutationStatus, Seq,
};
use maknae_config::{SensitiveList, TransportConfig};
use maknae_io::MutationDirectory;
use maknae_proto::{
    MutationGrant, MutationId, MutationLimits, MutationReport, MutationScope, Payload,
    ProtoErrCode, ProtoError, ReportedEffect, ReportedFinish, RespResult, Response, Verb,
    WriteMode, PROTOCOL_VERSION,
};
use maknae_security::{AttrValue, Authorizer, Decision, FsOperation, Lane};
use std::os::fd::{AsFd, BorrowedFd};
use std::{
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Semaphore,
};

const MAX_WORKERS: usize = 16;

/// The daemon's one mutation worker budget and per-uid gate, shared by every connection.
/// No orphan reclamation: the permit follows the actual blocking worker, and the uid claim
/// lives only as long as that worker.
#[derive(Clone)]
pub struct Mutations {
    capacity: Arc<Semaphore>,
    gate: UidGate,
}

impl Default for Mutations {
    fn default() -> Self {
        Mutations {
            capacity: Arc::new(Semaphore::new(MAX_WORKERS)),
            gate: UidGate::default(),
        }
    }
}

pub(crate) fn busy_reason(busy: Busy) -> &'static str {
    match busy {
        Busy::Requester => "mutation worker budget exhausted for this requester",
        Busy::Global => "mutation worker budget exhausted",
    }
}

pub(crate) const STORE_SLOTS_PER_UID: usize = 1;
const STORE_WORKERS: usize = 16;
static STORE_CAPACITY: OnceLock<Arc<Semaphore>> = OnceLock::new();
fn store_capacity() -> Arc<Semaphore> {
    Arc::clone(STORE_CAPACITY.get_or_init(|| Arc::new(Semaphore::new(STORE_WORKERS))))
}
static STORE_SLOTS: OnceLock<std::sync::Mutex<std::collections::HashMap<u32, Arc<Semaphore>>>> =
    OnceLock::new();

pub(crate) fn store_slots(uid: u32) -> Arc<Semaphore> {
    let mut slots = STORE_SLOTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    slots.retain(|_, s| Arc::strong_count(s) > 1);
    Arc::clone(
        slots
            .entry(uid)
            .or_insert_with(|| Arc::new(Semaphore::new(STORE_SLOTS_PER_UID))),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Blocked {
    NotStarted,
    Unknown,
}

impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotStarted => "store work did not start within its bound",
            Self::Unknown => "store work did not finish within its bound",
        })
    }
}

/// Runs on the requester's own slot, then a store worker; never on the mutation pool.
pub(crate) async fn blocking<T, F>(uid: u32, timeout: Duration, f: F) -> Result<T, Blocked>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let admitted = tokio::time::timeout_at(deadline, async {
        let own = store_slots(uid).acquire_owned().await.ok()?;
        let shared = store_capacity().acquire_owned().await.ok()?;
        Some((own, shared))
    })
    .await;
    let Ok(Some(held)) = admitted else {
        return Err(Blocked::NotStarted);
    };
    let work = tokio::task::spawn_blocking(move || {
        let _held = held;
        f()
    });
    match tokio::time::timeout_at(deadline, work).await {
        Ok(Ok(v)) => Ok(v),
        _ => Err(Blocked::Unknown),
    }
}

fn cwd_refused(e: maknae_io::IoError) -> String {
    format!("cwd evidence refused: {e}")
}

fn cwd_text(path: &Path) -> Result<String, String> {
    let path = path.to_str().ok_or("non-UTF-8 cwd")?.to_owned();
    checked(&path)?;
    Ok(path)
}

pub(crate) fn verify_cwd(fd: BorrowedFd<'_>) -> Result<String, String> {
    cwd_text(&maknae_io::verify_unconfined_directory(fd).map_err(cwd_refused)?)
}

/// [`verify_cwd`], with the identity of the inode it reports.
pub(crate) fn verify_cwd_identity(
    fd: BorrowedFd<'_>,
) -> Result<(String, maknae_io::DirectoryIdentity), String> {
    let (path, id) = maknae_io::verify_unconfined_directory_identity(fd).map_err(cwd_refused)?;
    Ok((cwd_text(&path)?, id))
}

enum Evidence {
    Object { _fd: OwnedFd },
    Directory { _directory: MutationDirectory },
}
enum Granted {
    Attempt(MutationScope),
    Stat(maknae_io::DelegatedMeta),
    List,
}
struct PreparedMutation {
    _evidence: Evidence,
    granted: Granted,
    paths: Vec<String>,
    kind: FsOperation,
    /// The kernel-reported path of a delegated existing directory a namespace
    /// mutation acts in: mkdir's nearest existing ancestor, a delete's or create's parent.
    within: Option<String>,
}
pub(crate) struct DurableIntent {
    pub(crate) record: AuditRecord,
}

fn path(verb: &Verb) -> Option<&str> {
    match verb {
        Verb::FsWrite { path, .. }
        | Verb::FsDelete { path, .. }
        | Verb::FsMkdir { path, .. }
        | Verb::Read { path, .. }
        | Verb::FsStat { path, .. }
        | Verb::FsList { path, .. } => Some(path),
        _ => None,
    }
}
fn mtime_secs(t: std::time::SystemTime) -> i64 {
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let before = e.duration();
            let whole = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
            -whole - i64::from(before.subsec_nanos() > 0)
        }
    }
}
fn stat_kind(kind: maknae_io::FileKind) -> maknae_proto::StatKind {
    match kind {
        maknae_io::FileKind::File => maknae_proto::StatKind::File,
        maknae_io::FileKind::Directory => maknae_proto::StatKind::Directory,
        maknae_io::FileKind::Symlink => maknae_proto::StatKind::Symlink,
        maknae_io::FileKind::Other => maknae_proto::StatKind::Other,
    }
}
pub(crate) fn citing(verb: &Verb) -> Option<(&'static str, Option<&str>)> {
    let (noun, conversation) = match verb {
        Verb::FsWrite { conversation, .. } => ("write", conversation),
        Verb::Read { conversation, .. } => ("read", conversation),
        Verb::FsStat { conversation, .. } => ("stat", conversation),
        Verb::FsList { conversation, .. } => ("list", conversation),
        Verb::FsMkdir { conversation, .. } => ("mkdir", conversation),
        Verb::FsDelete { conversation, .. } => ("delete", conversation),
        _ => return None,
    };
    Some((noun, conversation.as_deref()))
}
fn cited(verb: &Verb) -> Option<&str> {
    citing(verb).and_then(|(_, conversation)| conversation)
}
pub(crate) fn normal(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.contains('/')
        && !component.contains('\0')
}
pub(crate) fn checked(path: &str) -> Result<(), String> {
    if path.len() > maknae_proto::MAX_MUTATION_PATH_BYTES || path.contains('\0') {
        return Err("mutation path limit or NUL".into());
    }
    lexical_pregate(path).map_err(str::to_owned)
}
fn prepare(
    verb: Verb,
    fd: Option<OwnedFd>,
    home: &Path,
    lane: Lane,
) -> Result<PreparedMutation, String> {
    let asked = path(&verb).ok_or("not a mutation")?;
    checked(asked)?;
    if lane != Lane::Local {
        return Err("mutation requires local subject execution".into());
    }
    let fd = fd.ok_or(match verb {
        Verb::Read { .. } => "read descriptor missing",
        Verb::FsStat { .. } => "stat descriptor missing",
        Verb::FsList { .. } => "list descriptor missing",
        _ => "mutation descriptor missing",
    })?;
    if let Verb::FsList { .. } = verb {
        let refused = |e: maknae_io::IoError| format!("list evidence refused: {e}");
        let directory = maknae_io::verify_mutation_directory(fd).map_err(refused)?;
        maknae_io::refuse_enumerable(directory.as_fd(), directory.path()).map_err(refused)?;
        let path = directory
            .path()
            .to_str()
            .ok_or("non-UTF-8 directory path")?
            .to_owned();
        checked(&path)?;
        return Ok(PreparedMutation {
            _evidence: Evidence::Directory {
                _directory: directory,
            },
            granted: Granted::List,
            paths: vec![path],
            kind: FsOperation::Read,
            within: None,
        });
    }
    if let Verb::FsStat { .. } = verb {
        let refused = |e: maknae_io::IoError| format!("stat evidence refused: {e}");
        let verified = maknae_io::verify_stat_delegated(fd.as_fd()).map_err(refused)?;
        maknae_io::refuse_access_bearing(fd.as_fd(), &verified.path).map_err(refused)?;
        let path = verified
            .path
            .to_str()
            .ok_or("non-UTF-8 object path")?
            .to_owned();
        checked(&path)?;
        return Ok(PreparedMutation {
            _evidence: Evidence::Object { _fd: fd },
            granted: Granted::Stat(verified.meta),
            paths: vec![path],
            kind: FsOperation::Read,
            within: None,
        });
    }
    let object = match &verb {
        Verb::Read { .. } => Some((
            "read evidence refused",
            FsOperation::Read,
            ReportedEffect::ReadFile,
        )),
        Verb::FsWrite {
            mode: WriteMode::Existing,
            ..
        } => Some((
            "replacement evidence refused",
            FsOperation::WriteExisting,
            ReportedEffect::ReplacedFile,
        )),
        _ => None,
    };
    if let Some((refused, kind, effect)) = object {
        let verified = maknae_io::verify_delegated(fd.as_fd(), delegated_plan())
            .map_err(|e| format!("{refused}: {e}"))?;
        maknae_io::refuse_access_bearing(fd.as_fd(), &verified.path)
            .map_err(|e| format!("{refused}: {e}"))?;
        let path = verified
            .path
            .to_str()
            .ok_or("non-UTF-8 object path")?
            .to_owned();
        checked(&path)?;
        return Ok(PreparedMutation {
            _evidence: Evidence::Object { _fd: fd },
            granted: Granted::Attempt(MutationScope::Exact {
                path: path.clone(),
                effect,
            }),
            paths: vec![path],
            kind,
            within: None,
        });
    }
    let directory = maknae_io::verify_mutation_directory(fd)
        .map_err(|e| format!("namespace location evidence refused: {e}"))?;
    let within = directory
        .path()
        .to_str()
        .ok_or("non-UTF-8 directory path")?
        .to_owned();
    let mut current = directory.path().to_path_buf();
    let components = match &verb {
        Verb::FsMkdir {
            components,
            parents,
            ..
        } => {
            if components.is_empty()
                || components.len() > usize::from(maknae_proto::MAX_MUTATION_DEPTH)
                || (!parents && components.len() != 1)
            {
                return Err("invalid mkdir suffix length".into());
            }
            if components.iter().any(|c| !normal(c)) {
                return Err("invalid mkdir component".into());
            }
            let requested: Vec<_> = asked.split('/').skip(1).collect();
            if !requested.ends_with(&components.iter().map(String::as_str).collect::<Vec<_>>()) {
                return Err("mkdir suffix does not match requested path".into());
            }
            components.clone()
        }
        _ => vec![Path::new(asked)
            .file_name()
            .and_then(|p| p.to_str())
            .filter(|p| normal(p))
            .ok_or("missing normal leaf")?
            .to_owned()],
    };
    let mut paths = Vec::with_capacity(components.len());
    for component in components {
        current.push(component);
        let p = current
            .to_str()
            .ok_or("non-UTF-8 namespace path")?
            .to_owned();
        checked(&p)?;
        paths.push(p);
    }
    let root = paths.last().ok_or("missing mutation path")?.clone();
    let (kind, scope) = match verb {
        Verb::FsWrite {
            mode: WriteMode::CreateExclusive,
            ..
        } => (
            FsOperation::WriteCreate,
            MutationScope::Exact {
                path: root,
                effect: ReportedEffect::CreatedFile,
            },
        ),
        Verb::FsDelete { recursive, .. } => {
            if home.starts_with(&root) {
                return Err(DELETE_HOME.into());
            }
            if recursive {
                (
                    FsOperation::DeleteTree,
                    MutationScope::RecursiveDelete { root },
                )
            } else {
                (
                    FsOperation::DeleteEntry,
                    MutationScope::Exact {
                        path: root,
                        effect: ReportedEffect::DeletedEntry,
                    },
                )
            }
        }
        Verb::FsMkdir { parents, .. } => (
            FsOperation::Mkdir,
            if parents {
                MutationScope::Directories {
                    paths: paths.clone(),
                }
            } else {
                MutationScope::Exact {
                    path: root,
                    effect: ReportedEffect::CreatedDirectory,
                }
            },
        ),
        _ => return Err("invalid mutation operation".into()),
    };
    Ok(PreparedMutation {
        _evidence: Evidence::Directory {
            _directory: directory,
        },
        granted: Granted::Attempt(scope),
        paths,
        kind,
        within: Some(within),
    })
}

type DecidedBy = (Option<&'static str>, Option<maknae_security::RuleCitation>);
type AuthorizeErr = (String, String, DecidedBy);

/// The `fs.read` twin of a request (ADR-0034 decision 7): it is permitted only when a
/// read of the same path would be. A tree delete's twin keeps its operation, so the
/// read is decided over the whole subtree.
pub(crate) fn read_of(write: &maknae_security::Request) -> maknae_security::Request {
    let mut read = write.clone();
    read.action = maknae_security::Action("fs.read".into());
    let tree = matches!(
        write.context.0.get(maknae_security::CONTEXT_FS_OPERATION),
        Some(AttrValue::Str(op)) if FsOperation::parse(op) == Some(FsOperation::DeleteTree)
    );
    if !tree {
        read.context.0.insert(
            maknae_security::CONTEXT_FS_OPERATION,
            AttrValue::Str(FsOperation::Read.as_str().into()),
        );
    }
    read
}

fn needs_read(verb: &Verb) -> bool {
    match verb {
        Verb::FsWrite { .. } => true,
        Verb::FsMkdir { .. } | Verb::FsDelete { .. } => cited(verb).is_some(),
        _ => false,
    }
}

/// One file verb's request for one path, as the PDP decides it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn path_request(
    verb: &Verb,
    uid: u32,
    home: Option<&Path>,
    facts: Option<&ConversationFacts>,
    personal: Option<&AttrValue>,
    stamp: &Stamp<'_>,
    path: &str,
    kind: FsOperation,
) -> maknae_security::Request {
    let mut request = build_authz_request(verb, uid, home, Lane::Local, None, facts, stamp);
    request
        .resource
        .0
        .insert("path", AttrValue::Str(path.to_owned()));
    request.context.0.insert(
        maknae_security::CONTEXT_FS_OPERATION,
        AttrValue::Str(kind.as_str().into()),
    );
    if let Some(personal) = personal {
        request.context.0.insert(
            maknae_security::CONTEXT_SENSITIVE_PERSONAL,
            personal.clone(),
        );
    }
    request
}

/// Decides every path from one snapshot, and for an `fs.write` the `fs.read` twin
/// of each path too; a cited verb is also decided as an `fs.list` of the directory
/// it works in. Returns the role of the last path decided, in both arms (on a
/// deny, the path that refused, #275), and that path's rule, except on a deny
/// written in place of a permit that was never acted on. A permit cites the
/// write's rule; a deny cites the request that refused.
#[allow(clippy::too_many_arguments)]
fn authorize<P: Authorizer>(
    prepared: &PreparedMutation,
    verb: &Verb,
    uid: u32,
    home: Option<&Path>,
    authorizer: &P,
    policy_name: &str,
    facts: Option<&ConversationFacts>,
    personal: Option<&AttrValue>,
    stamp: &Stamp<'_>,
) -> Result<(DecidedBy, maknae_proto::ObjectLabel), AuthorizeErr> {
    let with_read = needs_read(verb);
    let mut requests = Vec::new();
    let mut decides: Vec<(&String, bool)> = Vec::new();
    if let (Some(within), Some(_)) = (&prepared.within, cited(verb)) {
        let mut list = path_request(
            verb,
            uid,
            home,
            facts,
            personal,
            stamp,
            within,
            FsOperation::Read,
        );
        list.action = maknae_security::Action("fs.list".into());
        requests.push(list);
        decides.push((within, true));
    }
    for path in &prepared.paths {
        let request = path_request(verb, uid, home, facts, personal, stamp, path, prepared.kind);
        let read = with_read.then(|| read_of(&request));
        requests.push(request);
        decides.push((path, false));
        if let Some(read) = read {
            requests.push(read);
            decides.push((path, true));
        }
    }
    let action = crate::handler::verb_to_action(verb);
    let verdicts = maknae_security::guarded_decide_cited_all(authorizer, &requests);
    let mut decided: DecidedBy = (None, None);
    for (i, d) in verdicts.into_iter().enumerate() {
        let (path, read) = decides[i];
        if !read {
            decided = (d.role, d.rule.clone());
        }
        // `combine(vec![..])` preserved: it is what produces the
        // "indeterminate operand blocks (fail-closed)" trail string.
        match maknae_security::finalize(maknae_security::combine(vec![d.verdict])) {
            Decision::Permit { obligations } => discharge_plan(&obligations).map_err(|_| {
                (
                    "unhonorable mutation obligation".to_string(),
                    path.clone(),
                    (decided.0, None),
                )
            })?,
            Decision::Deny { reason } if read => {
                return Err((
                    format!("{action} needs fs.read: {reason}"),
                    path.clone(),
                    (d.role, d.rule),
                ))
            }
            Decision::Deny { reason } => return Err((reason, path.clone(), decided)),
        }
    }
    let path = prepared.paths.last().expect("prepared nonempty paths");
    let request = requests.last().expect("one request per path");
    let label = object_label(policy_name, request).ok_or_else(|| {
        (
            "object label unresolved".to_string(),
            path.clone(),
            (decided.0, None),
        )
    })?;
    Ok((decided, label))
}

pub(crate) fn owned_personal(record: Option<&ConversationRecord>, uid: u32) -> Option<AttrValue> {
    record
        .filter(|rec| rec.owner == uid)
        .map(|rec| AttrValue::Set(rec.sensitive.iter().cloned().collect()))
}

/// The answer for an asked path on either list, decided before any descriptor, so it
/// depends only on the path.
struct Protection {
    list: &'static str,
    reason: String,
    entry: String,
}

/// The conversation's personal list for the `Protected` answer; `None` when it does not
/// parse, which leaves the refusal to the operand.
fn personal_list(personal: Option<&AttrValue>) -> Option<SensitiveList> {
    match personal {
        None => Some(SensitiveList::empty()),
        Some(AttrValue::Set(entries)) => {
            SensitiveList::from_entries(&entries.iter().cloned().collect::<Vec<_>>()).ok()
        }
        Some(_) => None,
    }
}

const DELETE_HOME: &str = "cannot delete the requester's home";

fn protection(
    verb: &Verb,
    asked: &str,
    home: &Path,
    host: &SensitiveList,
    personal: &SensitiveList,
) -> Option<Protection> {
    let decide = match verb {
        Verb::FsDelete { .. } => sensitive_subtree_match,
        _ => sensitive_match,
    };
    let (list, tag, entry) = match decide(
        Path::new(asked),
        Some(home),
        host,
        personal,
        maknae_config::native_fold(),
    ) {
        SensitiveMatch::Host(entry) => (maknae_proto::HOST_SENSITIVE_LIST, "host", entry),
        SensitiveMatch::Personal(entry) => {
            (maknae_proto::PERSONAL_SENSITIVE_LIST, "personal", entry)
        }
        SensitiveMatch::None | SensitiveMatch::Unbound => return None,
    };
    Some(Protection {
        list,
        reason: format!("sensitive: {tag} {entry}"),
        entry,
    })
}
fn mutation_meta(
    seq: u64,
    phase: MutationPhase,
    origin: MutationOrigin,
    status: MutationStatus,
) -> MutationAudit {
    MutationAudit {
        operation: None,
        authorized_paths: Vec::new(),
        intent_seq: seq,
        phase,
        origin,
        status,
        content_length: None,
        first_index: None,
        effects: Vec::new(),
        stopped_at: None,
        label: None,
        requested_page: None,
        requested_after: None,
    }
}
pub(crate) fn object_label(
    policy_name: &str,
    req: &maknae_security::Request,
) -> Option<maknae_proto::ObjectLabel> {
    let policy = crate::classification::select(policy_name)?;
    let level =
        crate::ceiling_authz::resolve_level(policy, crate::ceiling_authz::label_of(req)).ok()?;
    Some(maknae_proto::ObjectLabel {
        level: level.name,
        categories: Vec::new(),
    })
}
fn label_audit(label: &maknae_proto::ObjectLabel) -> maknae_audit_append::LabelAudit {
    maknae_audit_append::LabelAudit {
        level: label.level.clone(),
        categories: Vec::new(),
    }
}
#[allow(clippy::too_many_arguments)]
async fn commit_intent<E: AuditEmit>(
    emit: &E,
    mut record: AuditRecord,
    content_length: Option<u64>,
    kind: FsOperation,
    paths: Vec<String>,
    label: &maknae_proto::ObjectLabel,
    requested: Option<maknae_proto::PageRequest>,
    requested_after: Option<String>,
) -> Result<DurableIntent, ()> {
    record.outcome.result = "permit".into();
    record.outcome.reason = "authorized; intent alone does not establish execution".into();
    record.outcome.posture = "authorized".into();
    let mut meta = mutation_meta(
        record.seq,
        MutationPhase::Intent,
        MutationOrigin::KernelObserved,
        MutationStatus::IntentOnly,
    );
    meta.content_length = content_length;
    meta.operation = Some(match kind {
        FsOperation::WriteExisting => MutationOperation::WriteExisting,
        FsOperation::WriteCreate => MutationOperation::WriteCreate,
        FsOperation::DeleteEntry => MutationOperation::DeleteEntry,
        FsOperation::DeleteTree => MutationOperation::DeleteTree,
        FsOperation::Mkdir => MutationOperation::Mkdir,
        FsOperation::Read => MutationOperation::Read,
        FsOperation::Mount => return Err(()),
    });
    meta.authorized_paths = paths;
    meta.label = Some(label_audit(label));
    meta.requested_page = requested.map(|p| maknae_audit_append::PageAudit {
        offset_line: p.offset_line,
        limit_lines: p.limit_lines,
        column: p.column,
    });
    meta.requested_after = requested_after;
    record.mutation = Some(meta);
    emit.emit_within(&record, AUDIT_APPEND_TIMEOUT)
        .await
        .map_err(|_| ())?;
    Ok(DurableIntent { record })
}
pub(crate) fn completion(intent: &DurableIntent, seq: u64, status: MutationStatus) -> AuditRecord {
    let mut record = intent.record.clone();
    record.seq = seq;
    record.ts = crate::run::rfc3339_now();
    record.mutation = Some(mutation_meta(
        intent.record.seq,
        MutationPhase::Completion,
        MutationOrigin::KernelObserved,
        status,
    ));
    record.outcome.reason =
        "kernel-observed mutation outcome; authorization is separate from effect".into();
    record
}
pub(crate) async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    cfg: &TransportConfig,
    response: Response,
) {
    if let Ok(bytes) = maknae_proto::encode_response(&response) {
        if bytes.len() <= maknae_proto::ATTEMPT_RESPONSE_MAX {
            let _ = tokio::time::timeout(
                Duration::from_millis(cfg.read_timeout_ms),
                maknae_proto::write_frame(stream, maknae_proto::FrameClass::Attempt, &bytes),
            )
            .await;
        }
    }
}
async fn refuse<S: AsyncWrite + Unpin, E: AuditEmit>(
    stream: &mut S,
    cfg: &TransportConfig,
    emit: &E,
    record: AuditRecord,
    reason: String,
) {
    let answer = ProtoError {
        code: ProtoErrCode::Unauthorized,
        message: "not authorized".into(),
    };
    refuse_with(stream, cfg, emit, record, reason, answer).await;
}
pub(crate) async fn refuse_with<S: AsyncWrite + Unpin, E: AuditEmit>(
    stream: &mut S,
    cfg: &TransportConfig,
    emit: &E,
    mut record: AuditRecord,
    reason: String,
    answer: ProtoError,
) {
    record.outcome.result = "deny".into();
    record.outcome.reason = reason;
    record.outcome.posture = "unauthorized".into();
    if emit
        .emit_within(&record, AUDIT_APPEND_TIMEOUT)
        .await
        .is_ok()
    {
        send(
            stream,
            cfg,
            Response::new(PROTOCOL_VERSION, RespResult::Err(answer), None),
        )
        .await;
    }
}

/// How a disclosed answer ended, for its records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    Pending,
    Released,
    Withheld,
    Unknown,
}

/// Answers a permitted request whose intent is durable, and ends that intent with exactly one
/// Completion. A late or unframeable answer is refused before any write. With `progress`,
/// what is about to be released is recorded first, and nothing is sent unless it lands.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn disclose<S: AsyncWrite + Unpin, E: AuditEmit>(
    stream: &mut S,
    cfg: &TransportConfig,
    emit: &E,
    seq: &Seq,
    intent: &DurableIntent,
    account: &(dyn Fn(Delivery) -> String + Sync),
    progress: bool,
    answer: Payload,
    cap: usize,
    deadline: tokio::time::Instant,
    guard: &mut crate::desired::guard::Guard,
) -> bool {
    let encoded = match maknae_proto::encode_response(&Response::new(
        PROTOCOL_VERSION,
        RespResult::Ok(answer),
        None,
    )) {
        _ if tokio::time::Instant::now() >= deadline => {
            Err("deadline passed before the answer was recorded")
        }
        Err(_) => Err("answer could not be encoded"),
        Ok(bytes) if bytes.len() > cap => Err("answer exceeds the response frame"),
        Ok(bytes) => Ok(bytes),
    };
    let bytes = match encoded {
        Ok(bytes) => bytes,
        Err(why) => {
            let refusal = ProtoError {
                code: ProtoErrCode::Unauthorized,
                message: why.into(),
            };
            let record = completion(intent, seq.next(), MutationStatus::Incomplete);
            let reason = format!("{}; {why}", account(Delivery::Withheld));
            refuse_with(stream, cfg, emit, record, reason, refusal).await;
            return false;
        }
    };
    if progress {
        let mut record = completion(intent, seq.next(), MutationStatus::ReportedProgress);
        if let Some(meta) = record.mutation.as_mut() {
            meta.phase = MutationPhase::Progress;
            meta.origin = MutationOrigin::ClientReported;
        }
        record.outcome.reason = account(Delivery::Pending);
        if emit
            .emit_within(&record, AUDIT_APPEND_TIMEOUT)
            .await
            .is_err()
        {
            incomplete(cfg, emit, intent, seq, &account(Delivery::Withheld)).await;
            return false;
        }
    }
    if let Some(tripped) = guard.check() {
        incomplete(cfg, emit, intent, seq, &stopped(tripped)).await;
        return false;
    }
    let written = tokio::time::Instant::now() < deadline && {
        let write = tokio::time::timeout_at(
            deadline,
            maknae_proto::write_frame(stream, maknae_proto::FrameClass::Attempt, &bytes),
        );
        match crate::desired::unless_tripped(guard, write).await {
            Ok(done) => matches!(done, Ok(Ok(()))),
            Err(tripped) => {
                let mut cut = completion(intent, seq.next(), MutationStatus::Incomplete);
                cut.outcome.reason =
                    format!("{}; {}", stopped(tripped), account(Delivery::Unknown));
                cut.outcome.posture = "unavailable".into();
                if let Err(e) = emit.emit_within(&cut, AUDIT_APPEND_TIMEOUT).await {
                    eprintln!("maknaed: AUDIT WRITE FAILED on a disclosure's completion: {e}");
                }
                return false;
            }
        }
    };
    let (status, delivery, posture) = if written {
        (MutationStatus::Applied, Delivery::Released, "authorized")
    } else {
        (MutationStatus::Incomplete, Delivery::Unknown, "unavailable")
    };
    let mut done = completion(intent, seq.next(), status);
    done.outcome.reason = account(delivery);
    done.outcome.posture = posture.into();
    if let Err(e) = emit.emit_within(&done, AUDIT_APPEND_TIMEOUT).await {
        eprintln!("maknaed: AUDIT WRITE FAILED on a disclosure's completion: {e}");
    }
    written
}

pub(crate) fn stopped(tripped: crate::desired::guard::Tripped) -> String {
    format!("stopped ({})", tripped.name())
}

fn stat_account(delivery: Delivery) -> String {
    match delivery {
        Delivery::Pending => "metadata",
        Delivery::Released => "metadata released",
        Delivery::Withheld => "metadata withheld",
        Delivery::Unknown => "metadata: delivery unknown",
    }
    .into()
}
async fn untouched<E: AuditEmit>(emit: &E, seq: &Seq, base: &AuditRecord, why: &str) {
    let mut note = base.clone();
    note.seq = seq.next();
    note.mutation = None;
    note.outcome.reason = format!("conversation activity not recorded: {why}");
    note.outcome.posture = "unavailable".into();
    if let Err(e) = emit.emit_within(&note, AUDIT_APPEND_TIMEOUT).await {
        eprintln!("maknaed: AUDIT WRITE FAILED on conversation record: {e}");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptCaps {
    pub request: usize,
    pub response: usize,
}

impl Default for AttemptCaps {
    fn default() -> Self {
        AttemptCaps {
            request: maknae_proto::ATTEMPT_REQUEST_MAX,
            response: maknae_proto::ATTEMPT_RESPONSE_MAX,
        }
    }
}

/// Called once after request decode. True means this connection is consumed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle<S, E, P>(
    stream: &mut S,
    verb: &Verb,
    uid: u32,
    lane: Lane,
    delegated: &maknae_io::DelegatedFds,
    authorizer: Arc<P>,
    emit: Arc<E>,
    home: Result<PathBuf, crate::authz::HomeUnavailable>,
    cfg: &TransportConfig,
    seq: &Seq,
    mut record: AuditRecord,
    authz_timeout: Duration,
    caps: AttemptCaps,
    policy_name: &str,
    conversations: Arc<dyn ConversationStore>,
    stamp: &Stamp<'_>,
    sensitive: Arc<SensitiveList>,
    arrived: tokio::time::Instant,
    mutations: &Mutations,
    guard: &mut crate::desired::guard::Guard,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    E: AuditEmit + Send + Sync + 'static,
    P: Authorizer + Send + Sync + 'static,
{
    let Some(asked) = path(verb) else {
        return false;
    };
    record.object = Some(asked.into());
    let home = match home {
        Ok(home) => home,
        Err(cause) => {
            refuse(stream, cfg, &*emit, record, cause.reason()).await;
            return true;
        }
    };
    let (claim, permit) = match mutations.gate.try_admit(uid, &mutations.capacity) {
        Ok(slot) => slot.split(),
        Err(busy) => {
            refuse(stream, cfg, &*emit, record, busy_reason(busy).into()).await;
            return true;
        }
    };
    let fd = delegated.take();
    let original = verb.clone();
    let policy_name = policy_name.to_string();
    let stamped = match stamp {
        Stamp::Client => None,
        Stamp::Agent { agent, task } => Some(((*agent).clone(), task.cloned())),
    };
    let listing = matches!(verb, Verb::FsList { .. })
        .then(|| (stamped.clone(), home.clone(), Arc::clone(&authorizer)));
    let prepared = tokio::time::timeout(
        authz_timeout,
        tokio::task::spawn_blocking(move || {
            let _claim = claim;
            let asked = path(&original).ok_or("not a mutation")?;
            checked(asked)?;
            if matches!(original, Verb::FsDelete { .. }) && home.starts_with(asked) {
                return Err(DELETE_HOME.into());
            }
            let gathered = gather(&*conversations, uid, cited(&original), None);
            let personal = owned_personal(gathered.as_ref().and_then(|(_, rec)| rec.as_ref()), uid);
            if let Some(p) = personal_list(personal.as_ref())
                .and_then(|listed| protection(&original, asked, &home, &sensitive, &listed))
            {
                return Ok(Err(p));
            }
            let prepared = prepare(original.clone(), fd, &home, lane)?;
            let stamp = match &stamped {
                None => Stamp::Client,
                Some((agent, task)) => Stamp::Agent {
                    agent,
                    task: task.as_ref(),
                },
            };
            let decision = authorize(
                &prepared,
                &original,
                uid,
                Some(&home),
                &*authorizer,
                &policy_name,
                gathered.as_ref().map(|(facts, _)| facts),
                personal.as_ref(),
                &stamp,
            );
            let mut touch_failure = None;
            if let (Ok(_), Some((_, Some(rec)))) = (&decision, &gathered) {
                let now = crate::run::unix_now();
                if let Err(e) =
                    conversations.update(&rec.id, rec.fence, &mut |r| r.last_active = now)
                {
                    touch_failure = Some(e.to_string());
                }
            }
            let facts = gathered.as_ref().map(|(facts, _)| *facts);
            Ok::<_, String>(Ok((
                prepared,
                permit,
                decision,
                touch_failure,
                (facts, personal),
            )))
        }),
    )
    .await;
    let (prepared, permit, decision, touch_failure, (facts, personal)) = match prepared {
        Ok(Ok(Ok(Ok(p)))) => p,
        Ok(Ok(Ok(Err(p)))) => {
            let answer = ProtoError {
                code: ProtoErrCode::Protected,
                message: maknae_proto::protected_message(p.list, &p.entry),
            };
            refuse_with(stream, cfg, &*emit, record, p.reason, answer).await;
            return true;
        }
        Ok(Ok(Err(reason))) => {
            refuse(stream, cfg, &*emit, record, reason).await;
            return true;
        }
        _ => {
            refuse(
                stream,
                cfg,
                &*emit,
                record,
                "mutation preparation or policy timed out/failed".into(),
            )
            .await;
            return true;
        }
    };
    let decided = prepared
        .paths
        .last()
        .expect("prepared nonempty paths")
        .clone();
    if asked != decided {
        record.object_requested = Some(asked.into());
    }
    record.object = Some(decided);
    // #275: stamp the role BEFORE the deny branch, so the REFUSED mutation --
    // the security-interesting record -- attests the role it was refused under.
    // Both arms carry it; the permit arm alone would leave every denied
    // fs.write/fs.delete/fs.mkdir saying role=none while a role WAS resolved.
    let (role, rule) = match &decision {
        Ok((by, _)) => by,
        Err((_, _, by)) => by,
    };
    let mut record = crate::run::decision_record(record, *role, rule.as_ref());
    let label = match decision {
        Ok((_, label)) => label,
        Err((reason, denied_path, _)) => {
            record.object_requested = (asked != denied_path).then(|| asked.into());
            record.object = Some(denied_path);
            refuse(stream, cfg, &*emit, record, reason).await;
            return true;
        }
    };
    enum Next {
        Attempt(MutationScope),
        List,
        Stat(maknae_io::DelegatedMeta),
    }
    let next = match prepared.granted {
        Granted::Attempt(scope) => Next::Attempt(scope),
        Granted::List => Next::List,
        Granted::Stat(meta) => Next::Stat(meta),
    };
    let (requested, read_page, length, after) = match verb {
        Verb::Read { page, .. } => (
            *page,
            Some(page.unwrap_or(maknae_proto::WHOLE_FILE)),
            None,
            None,
        ),
        Verb::FsWrite { content_length, .. } => (None, None, Some(*content_length), None),
        Verb::FsList { after, .. } => (None, None, None, after.clone()),
        _ => (None, None, None, None),
    };
    let directory = prepared.paths.last().cloned();
    if let Ok(Ok(intent)) = tokio::time::timeout(
        Duration::from_millis(cfg.read_timeout_ms),
        commit_intent(
            &*emit,
            record,
            length,
            prepared.kind,
            prepared.paths,
            &label,
            requested,
            after.clone(),
        ),
    )
    .await
    {
        if let Some(why) = touch_failure {
            untouched(&*emit, seq, &intent.record, &why).await;
        }
        if let Some(tripped) = guard.check() {
            incomplete(cfg, &*emit, &intent, seq, &stopped(tripped)).await;
            drop(prepared._evidence);
            return true;
        }
        match (next, listing, directory) {
            (Next::Attempt(scope), _, _) => {
                attempt(
                    stream, cfg, caps, &*emit, intent, scope, label, read_page, seq, arrived, guard,
                )
                .await;
            }
            (Next::List, Some((stamped, home, authorizer)), Some(directory)) => {
                let decider = crate::listing::Decider {
                    authorizer,
                    verb: verb.clone(),
                    uid,
                    mutating: mutations.gate.clone(),
                    home,
                    facts,
                    personal,
                    stamped,
                };
                crate::listing::run(
                    stream,
                    cfg,
                    caps,
                    &*emit,
                    intent,
                    label,
                    seq,
                    crate::listing::Lister::new(directory, after, caps.response),
                    Arc::new(decider),
                    authz_timeout,
                    arrived + Duration::from_millis(cfg.read_timeout_ms),
                    permit,
                    guard,
                )
                .await;
            }
            (Next::Stat(meta), _, _) => {
                let answer = Payload::Stat(maknae_proto::StatView {
                    size: meta.size,
                    mtime_secs: mtime_secs(meta.mtime),
                    kind: stat_kind(meta.kind),
                });
                disclose(
                    stream,
                    cfg,
                    &*emit,
                    seq,
                    &intent,
                    &stat_account,
                    false,
                    answer,
                    caps.response,
                    arrived + Duration::from_millis(cfg.read_timeout_ms),
                    guard,
                )
                .await;
            }
            (Next::List, _, _) => {
                incomplete(cfg, &*emit, &intent, seq, "listing context missing").await;
            }
        }
    }
    drop(prepared._evidence);
    true
}

#[allow(clippy::too_many_arguments)]
async fn attempt<S: AsyncRead + AsyncWrite + Unpin, E: AuditEmit>(
    stream: &mut S,
    cfg: &TransportConfig,
    caps: AttemptCaps,
    emit: &E,
    intent: DurableIntent,
    scope: MutationScope,
    label: maknae_proto::ObjectLabel,
    read_page: Option<maknae_proto::PageRequest>,
    seq: &Seq,
    arrived: tokio::time::Instant,
    guard: &mut crate::desired::guard::Guard,
) {
    let id = MutationId {
        session_id: intent.record.session_id,
        intent_seq: intent.record.seq,
    };
    let limits = MutationLimits {
        max_effects: maknae_proto::MAX_MUTATION_EFFECTS,
        max_depth: maknae_proto::MAX_MUTATION_DEPTH,
        deadline_ms: cfg.read_timeout_ms,
        max_bytes: if matches!(
            scope,
            MutationScope::Exact {
                effect: ReportedEffect::ReadFile,
                ..
            }
        ) {
            crate::handler::READ_PAGE_MAX_BYTES
        } else {
            0
        },
    };
    let deadline = arrived + Duration::from_millis(limits.deadline_ms);
    let exchange = match read_page {
        Some(page) => MutationExchange::begin_paged(id, scope.clone(), limits, page),
        None => MutationExchange::begin(id, scope.clone(), limits),
    }
    .ok();
    let bytes = maknae_proto::encode_response(&Response::new(
        PROTOCOL_VERSION,
        RespResult::Ok(Payload::MutationAttempt(MutationGrant {
            id,
            scope,
            limits,
            label,
        })),
        None,
    ))
    .ok()
    .filter(|bytes| bytes.len() <= caps.response);
    let delivered = match (exchange, bytes) {
        (Some(exchange), Some(bytes)) if tokio::time::Instant::now() < deadline => matches!(
            tokio::time::timeout_at(
                deadline,
                maknae_proto::write_frame(stream, maknae_proto::FrameClass::Attempt, &bytes)
            )
            .await,
            Ok(Ok(()))
        )
        .then_some(exchange),
        _ => None,
    };
    let Some(mut exchange) = delivered else {
        incomplete(
            cfg,
            emit,
            &intent,
            seq,
            "attempt grant not delivered; no effect authorized",
        )
        .await;
        return;
    };
    loop {
        let result = tokio::time::timeout_at(
            deadline,
            maknae_proto::read_frame_of_class(
                stream,
                maknae_proto::FrameClass::Attempt,
                &maknae_proto::FrameCaps {
                    control: 0,
                    attempt: caps.request,
                    prompt: 0,
                    launch_input: 0,
                },
            ),
        )
        .await;
        let report = match result {
            Ok(Ok(bytes)) => maknae_proto::decode_mutation_report(&bytes).ok(),
            _ => None,
        };
        let Some(report) = report else {
            incomplete(
                cfg,
                emit,
                &intent,
                seq,
                "mutation report missing or malformed; effects unknown",
            )
            .await;
            return;
        };
        let Ok(pending) = exchange.validate_report(&report) else {
            incomplete(
                cfg,
                emit,
                &intent,
                seq,
                "mutation report rejected; effects unknown",
            )
            .await;
            return;
        };
        let mut record = completion(&intent, seq.next(), MutationStatus::ReportedProgress);
        let meta = record.mutation.as_mut().expect("completion metadata");
        meta.origin = MutationOrigin::ClientReported;
        let terminal = match &report {
            MutationReport::Batch {
                first_index,
                effects,
                ..
            } => {
                meta.phase = MutationPhase::Progress;
                meta.first_index = Some(*first_index);
                meta.effects = effects
                    .iter()
                    .map(|e| MutationEffectRecord {
                        path: e.path.clone(),
                        effect: match e.effect {
                            ReportedEffect::CreatedFile => MutationEffectKind::CreatedFile,
                            ReportedEffect::ReplacedFile => MutationEffectKind::ReplacedFile,
                            ReportedEffect::CreatedDirectory => {
                                MutationEffectKind::CreatedDirectory
                            }
                            ReportedEffect::DeletedEntry => MutationEffectKind::DeletedEntry,
                            ReportedEffect::ReadFile => MutationEffectKind::ReadFile,
                        },
                        length: e.length,
                        range: e.range.map(|r| maknae_audit_append::ByteRangeAudit {
                            start: r.start,
                            end: r.end,
                        }),
                        lines: e.lines.map(|l| maknae_audit_append::LineSpanAudit {
                            first: l.first,
                            last: l.last,
                            complete_last: l.complete_last,
                        }),
                    })
                    .collect();
                false
            }
            MutationReport::Finished {
                next_index,
                outcome,
                stopped_at,
                ..
            } => {
                meta.first_index = Some(*next_index);
                meta.stopped_at = stopped_at.clone();
                meta.status = match outcome {
                    ReportedFinish::Success => MutationStatus::ReportedSuccess,
                    ReportedFinish::OsRefused => MutationStatus::ReportedOsRefused,
                    ReportedFinish::Partial => MutationStatus::ReportedPartial,
                    ReportedFinish::LimitReached => MutationStatus::ReportedLimitReached,
                    ReportedFinish::PathChanged => MutationStatus::ReportedPathChanged,
                    ReportedFinish::UnsupportedName => MutationStatus::ReportedUnsupportedName,
                    ReportedFinish::DurabilityUnknown => MutationStatus::ReportedDurabilityUnknown,
                };
                true
            }
        };
        record.outcome.reason =
            "authenticated client report; effects not independently observed".into();
        if !matches!(
            tokio::time::timeout_at(deadline, emit.emit(&record)).await,
            Ok(Ok(()))
        ) {
            incomplete(
                cfg,
                emit,
                &intent,
                seq,
                "mutation report not recorded; effects unknown",
            )
            .await;
            return;
        }
        let Ok(ack) = exchange.acknowledge(pending) else {
            incomplete(cfg, emit, &intent, seq, ACK_UNDELIVERED).await;
            return;
        };
        let Ok(bytes) = maknae_proto::encode_mutation_ack(&ack) else {
            incomplete(cfg, emit, &intent, seq, ACK_UNDELIVERED).await;
            return;
        };
        // The grant already fit this immutable frame budget. Even an ack with
        // maximal integer fields is smaller than every grant encoding; the
        // encoding-bound invariant is checked in mutation_loop.rs.
        if let Some(tripped) = guard.check() {
            incomplete(cfg, emit, &intent, seq, &stopped(tripped)).await;
            return;
        }
        if !matches!(
            tokio::time::timeout_at(
                deadline,
                maknae_proto::write_frame(stream, maknae_proto::FrameClass::Attempt, &bytes)
            )
            .await,
            Ok(Ok(()))
        ) {
            incomplete(cfg, emit, &intent, seq, ACK_UNDELIVERED).await;
            return;
        }
        if terminal {
            return;
        }
    }
}
const ACK_UNDELIVERED: &str = "mutation acknowledgment not delivered; effects unknown";

pub(crate) async fn incomplete<E: AuditEmit>(
    cfg: &TransportConfig,
    emit: &E,
    intent: &DurableIntent,
    seq: &Seq,
    reason: &str,
) {
    let mut record = completion(intent, seq.next(), MutationStatus::Incomplete);
    record.outcome.reason = reason.into();
    let _ = tokio::time::timeout(
        Duration::from_millis(cfg.read_timeout_ms),
        emit.emit(&record),
    )
    .await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    fn unstopped() -> crate::desired::guard::Guard {
        crate::desired::guard::Guards::unstopped().guard(0, None, None)
    }

    fn test_mutations() -> &'static Mutations {
        static MUTATIONS: OnceLock<Mutations> = OnceLock::new();
        MUTATIONS.get_or_init(Mutations::default)
    }

    fn capacity() -> Arc<Semaphore> {
        Arc::clone(&test_mutations().capacity)
    }

    fn mutating() -> &'static UidGate {
        &test_mutations().gate
    }

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn verify_cwd_identity_is_verify_cwd_and_the_descriptors_identity() {
        let d = tempfile::tempdir().unwrap();
        let fd: OwnedFd = std::fs::File::open(d.path()).unwrap().into();
        let (path, identity) = verify_cwd_identity(fd.as_fd()).unwrap();
        assert_eq!(Ok(path), verify_cwd(fd.as_fd()));
        assert_eq!(Ok(identity), maknae_io::directory_identity(fd.as_fd()));
        let file = d.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let f: OwnedFd = std::fs::File::open(&file).unwrap().into();
        assert_eq!(
            verify_cwd_identity(f.as_fd()).map(|_| ()),
            verify_cwd(f.as_fd()).map(|_| ())
        );
    }

    #[test]
    fn a_released_store_slot_is_pruned() {
        let (released, held) = (4_170_201, 4_170_202);
        drop(store_slots(released));
        let _held = store_slots(held);
        let slots = STORE_SLOTS
            .get()
            .unwrap()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!slots.contains_key(&released));
        assert!(slots.contains_key(&held));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_requester_pins_only_its_own_store_slot() {
        let _turn = EUID_TURN.lock().await;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (stalled, other) = (4_170_101, 4_170_102);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = Arc::new(std::sync::Mutex::new(held));
        let entered = Arc::new(AtomicUsize::new(0));
        let attempts: Vec<_> = (0..4)
            .map(|_| {
                let (held, entered) = (Arc::clone(&held), Arc::clone(&entered));
                tokio::spawn(blocking(stalled, Duration::from_millis(300), move || {
                    entered.fetch_add(1, SeqCst);
                    let _ = held.lock().unwrap().recv();
                }))
            })
            .collect();
        let mut results = Vec::new();
        for a in attempts {
            results.push(a.await.unwrap());
        }
        results.sort_by_key(|r| *r == Err(Blocked::Unknown));
        assert_eq!(
            results,
            vec![
                Err(Blocked::NotStarted),
                Err(Blocked::NotStarted),
                Err(Blocked::NotStarted),
                Err(Blocked::Unknown)
            ]
        );
        assert_eq!(entered.load(SeqCst), STORE_SLOTS_PER_UID);
        assert_eq!(blocking(other, Duration::from_secs(5), || 7).await, Ok(7));
        assert!(mutating().try_claim(other).is_some());
        assert!(
            tokio::time::timeout(Duration::from_secs(5), capacity().acquire_owned())
                .await
                .is_ok(),
            "a shared worker is still free for another requester's mutation"
        );
        assert_eq!(
            blocking(stalled, Duration::from_millis(100), || 1).await,
            Err(Blocked::NotStarted)
        );
        release.send(()).unwrap();
        assert_eq!(blocking(stalled, Duration::from_secs(2), || 1).await, Ok(1));
    }

    #[test]
    fn blocked_work_names_whether_it_ever_started() {
        assert_eq!(
            Blocked::NotStarted.to_string(),
            "store work did not start within its bound"
        );
        assert_eq!(
            Blocked::Unknown.to_string(),
            "store work did not finish within its bound"
        );
    }

    #[test]
    fn the_object_label_is_the_ceiling_operands_resolution_with_no_categories() {
        let verb = Verb::Read {
            path: "/h/f".into(),
            conversation: None,
            page: None,
        };
        let plain = build_authz_request(&verb, 1000, None, Lane::Local, None, None, &Stamp::Client);
        let us = object_label("US", &plain).unwrap();
        assert_eq!(
            (us.level.as_str(), us.categories.len()),
            ("UNCLASSIFIED", 0)
        );
        let mut marked =
            build_authz_request(&verb, 1000, None, Lane::Local, None, None, &Stamp::Client);
        marked.resource.0.insert(
            maknae_security::RESOURCE_CLASSIFICATION,
            AttrValue::Str("SECRET//NOFORN".into()),
        );
        assert_eq!(object_label("US", &marked).unwrap().level, "SECRET");
        let mut foreign =
            build_authz_request(&verb, 1000, None, Lane::Local, None, None, &Stamp::Client);
        foreign.resource.0.insert(
            maknae_security::RESOURCE_CLASSIFICATION,
            AttrValue::Str("NOT A LEVEL".into()),
        );
        assert!(object_label("US", &foreign).is_none());
        assert!(object_label("NO-SUCH-SYSTEM", &plain).is_none());
    }

    struct Fixture {
        root: std::path::PathBuf,
        principal: maknae_config::Principal,
    }
    impl Fixture {
        fn new() -> Self {
            static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "mutation_prepare_{}_{}",
                std::process::id(),
                COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let root = root.canonicalize().unwrap();
            let principal = maknae_config::Principal {
                name: "operator".into(),
                uid: nix::unistd::geteuid().as_raw(),
            };
            Self { root, principal }
        }
        fn fd(&self) -> OwnedFd {
            std::fs::File::open(&self.root).unwrap().into()
        }
        fn mkdir(&self, parents: bool, components: Vec<String>) -> Verb {
            Verb::FsMkdir {
                path: self.root.join("one/two").to_str().unwrap().into(),
                parents,
                components,
                conversation: None,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn a_read_is_prepared_on_a_location_descriptor_as_an_exact_read() {
        let fx = Fixture::new();
        let target = fx.root.join("read-prepare-sentinel");
        std::fs::write(&target, b"sentinel").unwrap();
        let read = || Verb::Read {
            path: target.to_str().unwrap().into(),
            conversation: None,
            page: None,
        };
        let held = || Some(maknae_io::open_path_for_delegation(&target).unwrap());
        let prepared = prepare(read(), held(), &fx.root, Lane::Local).unwrap();
        assert_eq!(prepared.kind, FsOperation::Read);
        assert_eq!(prepared.paths, vec![target.to_str().unwrap().to_string()]);
        assert_eq!(
            scope_of(&prepared),
            &MutationScope::Exact {
                path: target.to_str().unwrap().into(),
                effect: ReportedEffect::ReadFile
            }
        );
        assert_eq!(
            prepare(read(), None, &fx.root, Lane::Local)
                .err()
                .as_deref(),
            Some("read descriptor missing")
        );
        assert!(prepare(read(), held(), &fx.root, Lane::Remote).is_err());
        assert!(prepare(read(), Some(fx.fd()), &fx.root, Lane::Local)
            .err()
            .unwrap()
            .starts_with("read evidence refused"));
        #[cfg(target_os = "linux")]
        assert!(prepare(
            read(),
            Some(std::fs::File::open(&target).unwrap().into()),
            &fx.root,
            Lane::Local
        )
        .err()
        .unwrap()
        .contains("confers access beyond location"));
        std::fs::hard_link(&target, fx.root.join("second-read-link")).unwrap();
        assert!(prepare(read(), held(), &fx.root, Lane::Local).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"sentinel");
    }
    fn fixture_pdp(fx: &Fixture) -> crate::Composition<maknae_authz_basic::HermeticAuthorizer> {
        let us = &maknae_config::BasicPolicy;
        fixture_pdp_with(
            fx,
            "schema_version: 1\nsensitive: []\n",
            crate::CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(us), us),
        )
    }
    fn fixture_pdp_with(
        fx: &Fixture,
        sensitive: &str,
        ceiling: crate::CeilingAuthorizer,
    ) -> crate::Composition<maknae_authz_basic::HermeticAuthorizer> {
        let paths = maknae_authz_basic::PolicyPaths::in_dir(&fx.root);
        let name = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .expect("NSS")
            .expect("the test euid has a passwd entry")
            .name;
        let files = [
            (
                &paths.authz,
                "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n    - \"Write(~/**)\"\n  deny: []\n"
                    .to_string(),
            ),
            (
                &paths.bindings,
                format!("schema_version: 1\nbindings:\n  user: [\"{name}\"]\n"),
            ),
        ];
        for (path, body) in files {
            std::fs::write(path, body).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        crate::test_fixtures::write_sensitive(&fx.root, sensitive);
        let baseline = maknae_authz_basic::HermeticAuthorizer::new(
            paths,
            fx.principal.clone(),
            maknae_config::TargetRequired {
                owner: None,
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None,
            },
            maknae_crypto::sha256,
        )
        .unwrap();
        crate::Composition::new(baseline, ceiling)
    }
    fn record() -> AuditRecord {
        serde_json::from_value(serde_json::json!({
            "ts":"test", "event":"request", "where":{"host":"test","component":"kernel","socket":"test"},
            "source":{"uid":0},"subject":{},"action":"fs.write",
            "outcome":{"result":"deny","reason":"pending","posture":"unauthorized"},
            "session_id":99,"seq":1,"au3_1":{},"integrity":{}
        })).unwrap()
    }
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<AuditRecord>>);
    impl AuditEmit for Recorder {
        fn emit(
            &self,
            record: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            self.0.lock().unwrap().push(record.clone());
            async { Ok(()) }
        }
    }
    struct Stall;
    impl AuditEmit for Stall {
        fn emit(
            &self,
            _: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            std::future::pending()
        }
    }
    #[tokio::test(start_paused = true)]
    async fn a_stalled_intent_record_gives_up_and_no_intent_is_durable() {
        let label = maknae_proto::ObjectLabel {
            level: "UNCLASSIFIED".into(),
            categories: Vec::new(),
        };
        let got = tokio::time::timeout(
            Duration::from_secs(60),
            commit_intent(
                &Stall,
                record(),
                None,
                FsOperation::Mkdir,
                Vec::new(),
                &label,
                None,
                None,
            ),
        )
        .await;
        assert!(
            matches!(got, Ok(Err(()))),
            "the intent append must give up within its bound"
        );
    }
    #[tokio::test(start_paused = true)]
    async fn a_stalled_refusal_record_gives_up_and_answers_nothing() {
        let mut stream: Vec<u8> = Vec::new();
        let got = tokio::time::timeout(
            Duration::from_secs(60),
            refuse(
                &mut stream,
                &TransportConfig::default(),
                &Stall,
                record(),
                "denied".into(),
            ),
        )
        .await;
        assert!(
            got.is_ok(),
            "the refusal append must give up within its bound"
        );
        assert!(
            stream.is_empty(),
            "a refusal without its record answers nothing"
        );
    }
    fn test_intent() -> DurableIntent {
        let mut record = record();
        record.outcome.result = "permit".into();
        record.mutation = Some(mutation_meta(
            record.seq,
            MutationPhase::Intent,
            MutationOrigin::KernelObserved,
            MutationStatus::IntentOnly,
        ));
        DurableIntent { record }
    }
    #[tokio::test(start_paused = true)]
    async fn an_answer_whose_progress_is_not_recorded_is_never_disclosed() {
        let answer = Payload::Stat(maknae_proto::StatView {
            size: 1,
            mtime_secs: 1,
            kind: maknae_proto::StatKind::File,
        });
        let mut stream: Vec<u8> = Vec::new();
        let got = tokio::time::timeout(
            Duration::from_secs(60),
            disclose(
                &mut stream,
                &TransportConfig::default(),
                &Stall,
                &Seq::new(),
                &test_intent(),
                &stat_account,
                true,
                answer.clone(),
                maknae_proto::ATTEMPT_RESPONSE_MAX,
                far_deadline(),
                &mut unstopped(),
            ),
        )
        .await;
        assert_eq!(
            got,
            Ok(false),
            "the progress append gives up within its bound"
        );
        assert!(stream.is_empty(), "no record, no answer");
        let emit = Recorder::default();
        assert!(
            disclose(
                &mut stream,
                &TransportConfig::default(),
                &emit,
                &Seq::new(),
                &test_intent(),
                &stat_account,
                true,
                answer.clone(),
                maknae_proto::ATTEMPT_RESPONSE_MAX,
                far_deadline(),
                &mut unstopped(),
            )
            .await
        );
        let trail = emit.0.lock().unwrap().clone();
        let phases: Vec<_> = trail
            .iter()
            .map(|r| r.mutation.as_ref().map(|m| (m.phase, m.status)))
            .collect();
        assert_eq!(
            phases,
            [
                Some((MutationPhase::Progress, MutationStatus::ReportedProgress)),
                Some((MutationPhase::Completion, MutationStatus::Applied))
            ]
        );
        let frame = maknae_proto::read_frame_of_class(
            &mut stream.as_slice(),
            maknae_proto::FrameClass::Attempt,
            &caps(),
        )
        .await
        .unwrap();
        assert_eq!(stat_payload(&frame), answer);
    }
    struct Delayed<P> {
        pdp: P,
        gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl<P: Authorizer> Authorizer for Delayed<P> {
        fn decide(&self, request: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(request).verdict
        }

        fn decide_reporting_role(
            &self,
            request: &maknae_security::Request,
        ) -> (maknae_security::Verdict, Option<&'static str>) {
            self.decide_cited(request).into()
        }

        fn decide_cited(&self, request: &maknae_security::Request) -> maknae_security::Decided {
            let (lock, wake) = &*self.gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = wake.wait(released).unwrap();
            }
            drop(released);
            self.pdp.decide_cited(request)
        }

        fn decide_cited_all(
            &self,
            requests: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            let (lock, wake) = &*self.gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = wake.wait(released).unwrap();
            }
            drop(released);
            self.pdp.decide_cited_all(requests)
        }
    }
    struct Release(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {
            let (released, wake) = &*self.0;
            *released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            wake.notify_all();
        }
    }
    static EUID_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    fn last_reason(emit: &Recorder) -> String {
        emit.0
            .lock()
            .unwrap()
            .last()
            .expect("a record")
            .outcome
            .reason
            .clone()
    }
    /// Records, running `then` as it appends the first record `when` picks.
    struct During {
        recs: Recorder,
        when: fn(&AuditRecord) -> bool,
        then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl During {
        fn new(when: fn(&AuditRecord) -> bool, then: impl FnOnce() + Send + 'static) -> Arc<Self> {
            Arc::new(Self {
                recs: Recorder::default(),
                when,
                then: std::sync::Mutex::new(Some(Box::new(then))),
            })
        }
    }
    impl AuditEmit for During {
        fn emit(
            &self,
            record: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            if (self.when)(record) {
                let then = self.then.lock().unwrap().take();
                if let Some(then) = then {
                    then();
                }
            }
            self.recs.emit(record)
        }
    }
    /// A guard on a working run of `hobi`'s, and its tasker's stop, which reports whether
    /// the stop's cut had retired once it was made.
    struct Stoppable {
        guard: crate::desired::guard::Guard,
        stop: Box<dyn FnOnce() + Send>,
        retired: Arc<std::sync::atomic::AtomicBool>,
    }
    fn stoppable() -> Stoppable {
        let desired = Arc::new(
            crate::desired::Desired::open(Box::new(crate::task_store::MemTaskBlobs::default()), 1)
                .unwrap(),
        );
        let store = Arc::new(crate::task::TaskStore::new().with_cut_log(desired.clone()));
        let cited = crate::test_fixtures::cited_task_in(&store, "hobi", 2001, Vec::new());
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let view = Arc::new(crate::enrollment::FixedEnrollment(
            [(hobi.clone(), 2001)].into(),
        ));
        let guards = crate::desired::guard::Guards::new(
            Arc::clone(&desired),
            Arc::clone(&store),
            view.clone(),
        );
        let guard = guards.guard(
            2001,
            Some(&hobi),
            Some(&crate::handler::TaskStamp::of(&cited)),
        );
        let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = {
            let retired = Arc::clone(&retired);
            let id = cited.signed.task.task_id;
            move || {
                store.stop(&id, &maknae_proto::Tasker::Uid(1000)).unwrap();
                desired.refresh(&store, &*view);
                let empty = desired.kernel().borrow().is_empty();
                retired.store(empty, std::sync::atomic::Ordering::SeqCst);
            }
        };
        Stoppable {
            guard,
            stop: Box::new(stop),
            retired,
        }
    }
    #[tokio::test(start_paused = true)]
    async fn an_answer_a_stop_lands_on_while_it_is_written_is_withheld_and_recorded_stopped() {
        let Stoppable {
            mut guard, stop, ..
        } = stoppable();
        let emit = Recorder::default();
        let (cfg, seq, intent) = (TransportConfig::default(), Seq::new(), test_intent());
        let (_unread, mut server) = tokio::io::duplex(16);
        let stopping = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            stop();
        };
        let (sent, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                disclose(
                    &mut server,
                    &cfg,
                    &emit,
                    &seq,
                    &intent,
                    &stat_account,
                    false,
                    stat161(),
                    maknae_proto::ATTEMPT_RESPONSE_MAX,
                    far_deadline(),
                    &mut guard,
                ),
                stopping
            )
        })
        .await
        .expect("the stop ends the write");
        assert!(!sent);
        let trail = emit.0.lock().unwrap().clone();
        assert_eq!(
            completion_of(&trail),
            (
                MutationPhase::Completion,
                MutationStatus::Incomplete,
                "permit".to_string(),
                "stopped (task-closed); metadata: delivery unknown".to_string()
            )
        );
        assert_eq!(trail.last().unwrap().outcome.posture, "unavailable");
    }
    fn retired(stoppable: &Arc<std::sync::atomic::AtomicBool>) -> bool {
        stoppable.load(std::sync::atomic::Ordering::SeqCst)
    }
    #[tokio::test]
    async fn a_file_grant_is_not_delivered_once_its_runs_cut_has_retired() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let seq = Seq::new();
        let target = fx.root.join("stopped-sentinel");
        std::fs::write(&target, b"untouched").unwrap();
        let verb = Verb::FsWrite {
            path: target.to_str().unwrap().into(),
            content_length: 0,
            mode: WriteMode::Existing,
            conversation: None,
        };
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_path_for_delegation(&target).unwrap());
        let Stoppable {
            mut guard,
            stop,
            retired: stopped,
        } = stoppable();
        let emit = During::new(|r| r.outcome.reason.starts_with("authorized; intent"), stop);
        let (mut client, mut server) = tokio::io::duplex(65536);
        let handled = handle(
            &mut server,
            &verb,
            fx.principal.uid,
            Lane::Local,
            &fds,
            Arc::new(fixture_pdp(&fx)),
            emit.clone(),
            Ok(fx.root.clone()),
            &cfg,
            &seq,
            record(),
            Duration::from_secs(10),
            AttemptCaps::default(),
            "US",
            Arc::new(crate::conversation::mem_store::MemStore::default()),
            &Stamp::Client,
            Arc::new(SensitiveList::empty()),
            tokio::time::Instant::now(),
            test_mutations(),
            &mut guard,
        );
        assert!(tokio::time::timeout(Duration::from_secs(20), handled)
            .await
            .unwrap());
        drop(server);
        assert!(
            retired(&stopped),
            "the stop's cut has retired before the grant"
        );
        let mut written = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut written)
            .await
            .unwrap();
        assert!(written.is_empty(), "no grant reaches the requester");
        assert_eq!(last_reason(&emit.recs), "stopped (task-closed)");
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
    }
    /// Lists `dir` under `guard`, answering each chunk in turn and running `between` after
    /// the first chunk's answer; the frames the requester read.
    async fn list_under(
        fx: &Fixture,
        dir: &Path,
        emit: Arc<During>,
        mut guard: crate::desired::guard::Guard,
        chunks: Vec<maknae_proto::ListChunk>,
        between: impl FnOnce(),
    ) -> Vec<Vec<u8>> {
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_directory_for_delegation(dir).unwrap());
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let verb = list_verb(dir, None);
        let (mut client, mut server) = tokio::io::duplex(1 << 20);
        let kernel = async {
            assert!(
                handle(
                    &mut server,
                    &verb,
                    fx.principal.uid,
                    Lane::Local,
                    &fds,
                    Arc::new(fixture_pdp(fx)),
                    emit,
                    Ok(fx.root.clone()),
                    &cfg,
                    &Seq::new(),
                    record(),
                    Duration::from_secs(10),
                    AttemptCaps::default(),
                    "US",
                    Arc::new(crate::conversation::mem_store::MemStore::default()),
                    &Stamp::Client,
                    Arc::new(SensitiveList::empty()),
                    tokio::time::Instant::now(),
                    test_mutations(),
                    &mut guard,
                )
                .await
            );
            drop(server);
        };
        let subject = async {
            let mut frames = Vec::new();
            let mut between = Some(between);
            let first = maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await
            .unwrap();
            frames.push(first.to_vec());
            for (i, chunk) in chunks.iter().enumerate() {
                if i == 1 {
                    between.take().unwrap()();
                }
                let body = maknae_proto::encode_list_chunk(chunk).unwrap();
                maknae_proto::write_frame(&mut client, maknae_proto::FrameClass::Attempt, &body)
                    .await
                    .unwrap();
                let Ok(reply) = maknae_proto::read_frame_of_class(
                    &mut client,
                    maknae_proto::FrameClass::Attempt,
                    &caps(),
                )
                .await
                else {
                    break;
                };
                frames.push(reply.to_vec());
            }
            frames
        };
        bounded(async { tokio::join!(kernel, subject) }).await.1
    }
    fn listed(names: &[&str], last: bool) -> maknae_proto::ListChunk {
        maknae_proto::ListChunk {
            entries: names
                .iter()
                .map(|n| maknae_proto::ListEntry {
                    name: (*n).into(),
                    dir: false,
                })
                .collect(),
            last,
            dropped: 0,
            unlisted: false,
            vanished: 0,
        }
    }
    fn answers(frames: &[Vec<u8>]) -> Vec<RespResult> {
        frames[1..]
            .iter()
            .map(|f| maknae_proto::decode_response(f).unwrap().result)
            .collect()
    }
    #[tokio::test]
    async fn a_listing_stopped_between_two_chunks_releases_nothing() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("stopped-list");
        std::fs::create_dir(&dir).unwrap();
        let Stoppable {
            guard,
            stop,
            retired: stopped,
        } = stoppable();
        let emit = During::new(|_| false, || {});
        let frames = list_under(
            &fx,
            &dir,
            emit.clone(),
            guard,
            vec![
                listed(&["a"], false),
                listed(&["b"], false),
                listed(&["c"], true),
            ],
            stop,
        )
        .await;
        assert!(
            retired(&stopped),
            "the stop's cut retired between the chunks"
        );
        assert_eq!(answers(&frames), [RespResult::Ok(Payload::ListContinue)]);
        assert_eq!(last_reason(&emit.recs), "stopped (task-closed)");
    }
    #[tokio::test]
    async fn a_listing_stopped_after_its_last_chunk_releases_no_page() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("stopped-page");
        std::fs::create_dir(&dir).unwrap();
        let Stoppable {
            guard,
            stop,
            retired: stopped,
        } = stoppable();
        let emit = During::new(
            |r| {
                r.mutation
                    .as_ref()
                    .is_some_and(|m| m.status == MutationStatus::ReportedProgress)
            },
            stop,
        );
        let frames = list_under(
            &fx,
            &dir,
            emit.clone(),
            guard,
            vec![listed(&["a"], false), listed(&["b"], true)],
            || {},
        )
        .await;
        assert!(
            retired(&stopped),
            "the stop's cut retired after the page's record"
        );
        assert_eq!(answers(&frames), [RespResult::Ok(Payload::ListContinue)]);
        assert_eq!(last_reason(&emit.recs), "stopped (task-closed)");
    }
    #[tokio::test]
    async fn an_attempt_stopped_after_its_report_is_not_acknowledged() {
        use maknae_proto::{EffectEntry, MutationReport};
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let target = fx.root.join("stopped-ack");
        std::fs::write(&target, b"x").unwrap();
        let verb = Verb::FsWrite {
            path: target.to_str().unwrap().into(),
            content_length: 0,
            mode: WriteMode::Existing,
            conversation: None,
        };
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_path_for_delegation(&target).unwrap());
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let Stoppable {
            mut guard,
            stop,
            retired: stopped,
        } = stoppable();
        let emit = During::new(
            |r| r.outcome.reason.starts_with("authenticated client report"),
            stop,
        );
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let kernel = async {
            assert!(
                handle(
                    &mut server,
                    &verb,
                    fx.principal.uid,
                    Lane::Local,
                    &fds,
                    Arc::new(fixture_pdp(&fx)),
                    emit.clone(),
                    Ok(fx.root.clone()),
                    &cfg,
                    &Seq::new(),
                    record(),
                    Duration::from_secs(10),
                    AttemptCaps::default(),
                    "US",
                    Arc::new(crate::conversation::mem_store::MemStore::default()),
                    &Stamp::Client,
                    Arc::new(SensitiveList::empty()),
                    tokio::time::Instant::now(),
                    test_mutations(),
                    &mut guard,
                )
                .await
            );
            drop(server);
        };
        let subject = async {
            let grant = maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await
            .unwrap();
            let RespResult::Ok(Payload::MutationAttempt(grant)) =
                maknae_proto::decode_response(&grant).unwrap().result
            else {
                panic!("a grant");
            };
            let report = MutationReport::Batch {
                id: grant.id,
                first_index: 0,
                effects: vec![EffectEntry {
                    path: target.to_str().unwrap().into(),
                    effect: ReportedEffect::ReplacedFile,
                    length: None,
                    range: None,
                    lines: None,
                }],
            };
            maknae_proto::write_frame(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &maknae_proto::encode_mutation_report(&report).unwrap(),
            )
            .await
            .unwrap();
            let mut rest = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest)
                .await
                .unwrap();
            rest
        };
        let rest = bounded(async { tokio::join!(kernel, subject) }).await.1;
        assert!(retired(&stopped), "the stop's cut retired before the ack");
        assert!(rest.is_empty(), "no ack follows the report");
        assert_eq!(last_reason(&emit.recs), "stopped (task-closed)");
    }
    #[tokio::test]
    async fn the_same_uid_starts_another_action_while_its_first_is_in_the_exchange() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let seq = Seq::new();
        let target = fx.root.join("exchange-sentinel");
        std::fs::write(&target, b"untouched").unwrap();
        let verb = Verb::FsWrite {
            path: target.to_str().unwrap().into(),
            content_length: 0,
            mode: WriteMode::Existing,
            conversation: None,
        };
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_path_for_delegation(&target).unwrap());
        let (mut client, mut server) = tokio::io::duplex(65536);
        let mut guard = unstopped();
        let first = handle(
            &mut server,
            &verb,
            fx.principal.uid,
            Lane::Local,
            &fds,
            Arc::new(fixture_pdp(&fx)),
            Arc::new(Recorder::default()),
            Ok(fx.root.clone()),
            &cfg,
            &seq,
            record(),
            Duration::from_secs(10),
            AttemptCaps::default(),
            "US",
            Arc::new(crate::conversation::mem_store::MemStore::default()),
            &Stamp::Client,
            Arc::new(SensitiveList::empty()),
            tokio::time::Instant::now(),
            test_mutations(),
            &mut guard,
        );
        let second_emit = Arc::new(Recorder::default());
        let second = async {
            let grant = tokio::time::timeout(
                Duration::from_secs(10),
                maknae_proto::read_frame_of_class(
                    &mut client,
                    maknae_proto::FrameClass::Attempt,
                    &maknae_proto::FrameCaps {
                        control: 0,
                        attempt: maknae_proto::ATTEMPT_RESPONSE_MAX,
                        prompt: 0,
                        launch_input: 0,
                    },
                ),
            )
            .await
            .expect("the grant arrives in time")
            .expect("a grant frame");
            assert!(matches!(
                maknae_proto::decode_response(&grant).unwrap().result,
                RespResult::Ok(Payload::MutationAttempt(_))
            ));
            let (_idle, mut other) = tokio::io::duplex(65536);
            assert!(
                handle(
                    &mut other,
                    &verb,
                    fx.principal.uid,
                    Lane::Local,
                    &maknae_io::DelegatedFds::new(1),
                    Arc::new(fixture_pdp(&fx)),
                    second_emit.clone(),
                    Ok(fx.root.clone()),
                    &cfg,
                    &seq,
                    record(),
                    Duration::from_secs(10),
                    AttemptCaps::default(),
                    "US",
                    Arc::new(crate::conversation::mem_store::MemStore::default()),
                    &Stamp::Client,
                    Arc::new(SensitiveList::empty()),
                    tokio::time::Instant::now(),
                    test_mutations(),
                    &mut unstopped(),
                )
                .await
            );
            drop(client);
        };
        let (consumed, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(first, second)
        })
        .await
        .expect("both actions end once the client goes away");
        assert!(consumed);
        assert_eq!(
            last_reason(&second_emit),
            "mutation descriptor missing",
            "the second action reached its own worker"
        );
    }
    #[tokio::test]
    async fn an_unusable_home_is_refused_with_its_cause_before_any_slot() {
        use crate::authz::HomeUnavailable;
        let fx = Fixture::new();
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let seq = Seq::new();
        let target = fx.root.join("unusable-home-sentinel");
        std::fs::write(&target, b"untouched").unwrap();
        let verb = Verb::FsWrite {
            path: target.to_str().unwrap().into(),
            content_length: 0,
            mode: WriteMode::Existing,
            conversation: None,
        };
        for (uid, cause) in (4_350_100..).zip([
            HomeUnavailable::Unresolvable,
            HomeUnavailable::TimedOut,
            HomeUnavailable::RequesterAtCapacity,
            HomeUnavailable::AtCapacity,
        ]) {
            let held = mutating().try_claim(uid).expect("an unclaimed uid");
            let fds = maknae_io::DelegatedFds::new(1);
            fds.push(maknae_io::open_path_for_delegation(&target).unwrap());
            let emit = Arc::new(Recorder::default());
            let (_client, mut server) = tokio::io::duplex(65536);
            assert!(
                handle(
                    &mut server,
                    &verb,
                    uid,
                    Lane::Local,
                    &fds,
                    Arc::new(fixture_pdp(&fx)),
                    emit.clone(),
                    Err(cause),
                    &cfg,
                    &seq,
                    record(),
                    Duration::from_secs(10),
                    AttemptCaps::default(),
                    "US",
                    Arc::new(crate::conversation::mem_store::MemStore::default()),
                    &Stamp::Client,
                    Arc::new(SensitiveList::empty()),
                    tokio::time::Instant::now(),
                    test_mutations(),
                    &mut unstopped(),
                )
                .await
            );
            assert_eq!(last_reason(&emit), cause.reason(), "{cause:?}");
            assert!(fds.take().is_some(), "no worker took the descriptor");
            drop(held);
        }
    }
    #[tokio::test]
    async fn admission_capacity_stays_with_timed_out_real_policy_worker() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let emit = Arc::new(Recorder::default());
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let seq = Seq::new();
        let authorizer = Arc::new(fixture_pdp(&fx));
        let authorizer_for_second = Arc::new(fixture_pdp(&fx));
        let (_client, mut server) = tokio::io::duplex(65536);
        let fds = maknae_io::DelegatedFds::new(4);
        assert!(
            !handle(
                &mut server,
                &Verb::Ping,
                fx.principal.uid,
                Lane::Local,
                &fds,
                authorizer.clone(),
                emit.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &seq,
                record(),
                Duration::from_secs(1),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await
        );
        assert!(emit.0.lock().unwrap().is_empty());
        let target = fx.root.join("capacity-sentinel");
        std::fs::write(&target, b"untouched").unwrap();
        let verb = Verb::FsWrite {
            path: target.to_str().unwrap().into(),
            content_length: 0,
            mode: WriteMode::Existing,
            conversation: None,
        };
        let full = tokio::time::timeout(
            Duration::from_secs(1),
            capacity().acquire_many_owned(MAX_WORKERS as u32),
        )
        .await
        .expect("idle admission budget is available")
        .unwrap();
        assert!(
            handle(
                &mut server,
                &verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                authorizer,
                emit.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &seq,
                record(),
                Duration::from_secs(1),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await
        );
        assert!(emit
            .0
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .outcome
            .reason
            .contains("budget"));
        drop(full);
        fds.push(maknae_io::open_path_for_delegation(&target).unwrap());
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let release = Release(gate.clone());
        let delayed = Arc::new(Delayed {
            pdp: fixture_pdp(&fx),
            gate: gate.clone(),
        });
        handle(
            &mut server,
            &verb,
            fx.principal.uid,
            Lane::Local,
            &fds,
            delayed,
            emit.clone(),
            Ok(fx.root.clone()),
            &cfg,
            &seq,
            record(),
            Duration::from_millis(20),
            AttemptCaps::default(),
            "US",
            Arc::new(crate::conversation::mem_store::MemStore::default()),
            &Stamp::Client,
            Arc::new(SensitiveList::empty()),
            tokio::time::Instant::now(),
            test_mutations(),
            &mut unstopped(),
        )
        .await;
        assert!(emit
            .0
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .outcome
            .reason
            .contains("timed out"));
        assert_eq!(
            capacity().available_permits(),
            MAX_WORKERS - 1,
            "timeout cannot reclaim a live worker's permit"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        let rejected = Arc::new(Recorder::default());
        assert!(
            handle(
                &mut server,
                &verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                authorizer_for_second.clone(),
                rejected.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &seq,
                record(),
                Duration::from_secs(1),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await
        );
        assert_eq!(
            rejected.0.lock().unwrap().last().unwrap().outcome.reason,
            "mutation worker budget exhausted for this requester"
        );
        assert_eq!(
            capacity().available_permits(),
            MAX_WORKERS - 1,
            "a uid already in flight takes no global slot"
        );
        let other = Arc::new(Recorder::default());
        assert!(
            handle(
                &mut server,
                &verb,
                fx.principal.uid.wrapping_add(4_350_000),
                Lane::Local,
                &fds,
                authorizer_for_second,
                other.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &seq,
                record(),
                Duration::from_secs(1),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await
        );
        assert_eq!(
            other.0.lock().unwrap().last().unwrap().outcome.reason,
            "mutation descriptor missing",
            "another uid still reaches its own worker"
        );
        drop(release);
        tokio::time::timeout(Duration::from_secs(2), async {
            while capacity().available_permits() != MAX_WORKERS
                || mutating().try_claim(fx.principal.uid).is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the slot and the uid claim return when the worker ends");
        assert_eq!(
            std::fs::read(target).unwrap(),
            b"untouched",
            "a late permit cannot resurrect a timed-out request"
        );
    }
    #[test]
    fn canonical_paths_and_normal_components_reject_ambiguous_names_and_boundaries() {
        for p in ["", "relative", "/../x", "/./x", "/x//y", "/x/", "/x\0y"] {
            assert!(checked(p).is_err(), "{p:?}");
        }
        let exact = format!("/{}", "x".repeat(maknae_proto::MAX_MUTATION_PATH_BYTES - 1));
        assert!(checked(&exact).is_ok());
        assert!(checked(&(exact + "x")).is_err());
        for leaf in ["", ".", "..", "a/b", "a\0b"] {
            assert!(!normal(leaf), "{leaf:?}");
        }
        assert!(normal("uniçode"));
        assert!(normal("ordinary"));
    }
    #[test]
    fn preparation_requires_local_real_descriptor_and_valid_mkdir_suffix() {
        let fx = Fixture::new();
        assert!(prepare(Verb::Ping, None, &fx.root, Lane::Local).is_err());
        assert!(prepare(
            fx.mkdir(true, vec!["one".into(), "two".into()]),
            Some(fx.fd()),
            &fx.root,
            Lane::Remote
        )
        .is_err());
        assert!(prepare(
            fx.mkdir(true, vec!["one".into(), "two".into()]),
            None,
            &fx.root,
            Lane::Local
        )
        .is_err());
        for (parents, components) in [
            (false, vec!["one".into(), "two".into()]),
            (true, vec!["x".into(); 129]),
            (true, vec!["".into()]),
            (true, vec![".".into()]),
            (true, vec!["bad/name".into()]),
            (true, vec!["bad\0name".into()]),
        ] {
            assert!(prepare(
                fx.mkdir(parents, components),
                Some(fx.fd()),
                &fx.root,
                Lane::Local
            )
            .is_err());
        }
        assert!(prepare(
            Verb::FsDelete {
                path: "/".into(),
                recursive: false,
                conversation: None,
            },
            Some(fx.fd()),
            &fx.root,
            Lane::Local
        )
        .is_err());
        assert!(prepare(
            Verb::FsDelete {
                path: "/../x".into(),
                recursive: false,
                conversation: None,
            },
            Some(fx.fd()),
            &fx.root,
            Lane::Local
        )
        .is_err());
        let target = fx.root.join("real-file");
        std::fs::write(&target, b"sentinel").unwrap();
        assert!(prepare(
            fx.mkdir(true, vec!["two".into()]),
            Some(std::fs::File::open(&target).unwrap().into()),
            &fx.root,
            Lane::Local
        )
        .is_err());
        let write = || Verb::FsWrite {
            path: target.to_str().unwrap().into(),
            content_length: 0,
            mode: WriteMode::Existing,
            conversation: None,
        };
        let held = || Some(maknae_io::open_path_for_delegation(&target).unwrap());
        let prepared = prepare(write(), held(), &fx.root, Lane::Local).unwrap();
        assert_eq!(prepared.kind, FsOperation::WriteExisting);
        assert_eq!(prepared.paths, vec![target.to_str().unwrap().to_string()]);
        assert_eq!(
            scope_of(&prepared),
            &MutationScope::Exact {
                path: target.to_str().unwrap().into(),
                effect: ReportedEffect::ReplacedFile
            }
        );
        assert!(prepare(write(), Some(fx.fd()), &fx.root, Lane::Local).is_err());
        std::fs::hard_link(&target, fx.root.join("second-link")).unwrap();
        assert!(prepare(write(), held(), &fx.root, Lane::Local).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"sentinel");
    }
    struct ReloadsAfterEachDecision {
        pdp: crate::Composition<maknae_authz_basic::HermeticAuthorizer>,
        policy: std::path::PathBuf,
        next: String,
    }
    impl ReloadsAfterEachDecision {
        fn reload(&self) {
            std::fs::write(&self.policy, &self.next).unwrap();
            self.pdp.baseline().reload_from_file().unwrap();
        }
    }
    impl Authorizer for ReloadsAfterEachDecision {
        fn decide(&self, request: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(request).verdict
        }
        fn decide_cited(&self, request: &maknae_security::Request) -> maknae_security::Decided {
            let d = self.pdp.decide_cited(request);
            self.reload();
            d
        }
        fn decide_cited_all(
            &self,
            requests: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            let all = self.pdp.decide_cited_all(requests);
            self.reload();
            all
        }
    }
    #[tokio::test]
    async fn a_reload_between_paths_cannot_split_a_mutation_across_snapshots() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let pdp = fixture_pdp(&fx);
        let policy = fx.root.join("authz.yaml");
        let next = std::fs::read_to_string(&policy)
            .unwrap()
            .replace("deny: []", "deny:\n    - \"Write(~/one/two)\"");
        let pdp = ReloadsAfterEachDecision { pdp, policy, next };
        let verb = fx.mkdir(true, vec!["one".into(), "two".into()]);
        let prepared = prepare(verb.clone(), Some(fx.fd()), &fx.root, Lane::Local).unwrap();
        assert_eq!(prepared.paths.len(), 2);
        let (by, _) = authorize(
            &prepared,
            &verb,
            fx.principal.uid,
            Some(&fx.root),
            &pdp,
            "US",
            None,
            None,
            &Stamp::Client,
        )
        .expect("both paths decided on the snapshot in force when the mutation began");
        let rule = by.1.expect("the permit cites its allow rule");
        assert!(rule.section.ends_with("#permissions"), "{rule:?}");
        let (reason, path, _) = authorize(
            &prepared,
            &verb,
            fx.principal.uid,
            Some(&fx.root),
            &pdp,
            "US",
            None,
            None,
            &Stamp::Client,
        )
        .unwrap_err();
        assert!(reason.contains("Write(~/one/two)"), "{reason}");
        assert_eq!(path, prepared.paths[1]);
    }
    #[tokio::test]
    async fn every_twin_refusal_names_its_verb_and_a_tree_delete_needs_read_beneath() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let pdp = fixture_pdp(&fx);
        let policy = fx.root.join("authz.yaml");
        let tree = fx.root.join("tree-660");
        std::fs::create_dir_all(tree.join("hidden-660")).unwrap();
        std::fs::write(tree.join("hidden-660/f"), b"x").unwrap();
        std::fs::write(fx.root.join("entry-660"), b"x").unwrap();
        let p = |name: &str| fx.root.join(name).to_str().unwrap().to_string();
        let verbs = |conversation: Option<&str>| {
            let conversation = conversation.map(str::to_string);
            [
                (
                    Verb::FsWrite {
                        path: p("entry-660"),
                        content_length: 1,
                        mode: maknae_proto::WriteMode::Existing,
                        conversation: conversation.clone(),
                    },
                    "fs.write needs fs.read: ",
                ),
                (
                    Verb::FsMkdir {
                        path: p("made-660"),
                        parents: false,
                        components: vec!["made-660".into()],
                        conversation: conversation.clone(),
                    },
                    "fs.mkdir needs fs.read: ",
                ),
                (
                    Verb::FsDelete {
                        path: p("entry-660"),
                        recursive: false,
                        conversation: conversation.clone(),
                    },
                    "fs.delete needs fs.read: ",
                ),
                (
                    Verb::FsDelete {
                        path: p("tree-660"),
                        recursive: true,
                        conversation,
                    },
                    "fs.delete needs fs.read: ",
                ),
            ]
        };
        let decide = |verb: &Verb| {
            let fd = match verb {
                Verb::FsWrite { .. } => {
                    maknae_io::open_path_for_delegation(&fx.root.join("entry-660")).unwrap()
                }
                _ => fx.fd(),
            };
            let prepared = prepare(verb.clone(), Some(fd), &fx.root, Lane::Local).unwrap();
            authorize(
                &prepared,
                verb,
                fx.principal.uid,
                Some(&fx.root),
                &pdp,
                "US",
                None,
                None,
                &Stamp::Client,
            )
        };
        let reload = |allow: &str, deny: &str| {
            std::fs::write(
                &policy,
                format!("schema_version: 1\npermissions:\n  allow:\n{allow}  deny:{deny}\n"),
            )
            .unwrap();
            pdp.baseline().reload_from_file().unwrap();
        };
        reload("    - \"Write(~/**)\"\n", " []");
        for (verb, prefix) in verbs(Some("conv-660")) {
            let (reason, _, _) = decide(&verb).unwrap_err();
            assert!(reason.starts_with(prefix), "{reason}");
        }
        for (verb, _) in verbs(None).into_iter().skip(1) {
            assert!(
                decide(&verb).is_ok(),
                "uncited {verb:?} is decided as before"
            );
        }
        reload(
            "    - \"Read(~/**)\"\n    - \"Write(~/**)\"\n",
            "\n    - \"Read(~/tree-660/hidden-660/**)\"",
        );
        let [_, mkdir, entry, tree_delete] = verbs(Some("conv-660"));
        assert!(decide(&mkdir.0).is_ok());
        assert!(decide(&entry.0).is_ok());
        let (reason, _, by) = decide(&tree_delete.0).unwrap_err();
        assert!(reason.starts_with("fs.delete needs fs.read: "), "{reason}");
        assert!(
            reason.contains("Read(~/tree-660/hidden-660/**)"),
            "{reason}"
        );
        assert_eq!(
            by.1.expect("the deny cites its rule").key,
            "rule:permissions:deny:0"
        );
        let [_, _, _, uncited_tree] = verbs(None);
        assert!(decide(&uncited_tree.0).is_ok());
        assert!(tree.join("hidden-660/f").exists());
    }
    #[tokio::test]
    async fn a_write_is_permitted_only_when_a_read_of_the_same_path_is() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let pdp = fixture_pdp(&fx);
        let policy = fx.root.join("authz.yaml");
        let existing = fx.root.join("write-needs-read-existing");
        std::fs::write(&existing, b"x").unwrap();
        let created = fx.root.join("write-needs-read-created");
        let write = |p: &Path, mode| Verb::FsWrite {
            path: p.to_str().unwrap().into(),
            content_length: 1,
            mode,
            conversation: None,
        };
        let cases = [
            (
                write(&existing, maknae_proto::WriteMode::Existing),
                maknae_io::open_path_for_delegation(&existing).unwrap(),
            ),
            (
                write(&created, maknae_proto::WriteMode::CreateExclusive),
                fx.fd(),
            ),
        ];
        let decide = |verb: &Verb, fd: &OwnedFd| {
            let prepared = prepare(
                verb.clone(),
                Some(fd.try_clone().unwrap()),
                &fx.root,
                Lane::Local,
            )
            .unwrap();
            authorize(
                &prepared,
                verb,
                fx.principal.uid,
                Some(&fx.root),
                &pdp,
                "US",
                None,
                None,
                &Stamp::Client,
            )
        };
        let reload = |allow: &str, deny: &str| {
            std::fs::write(
                &policy,
                format!("schema_version: 1\npermissions:\n  allow:\n{allow}  deny:{deny}\n"),
            )
            .unwrap();
            pdp.baseline().reload_from_file().unwrap();
        };
        reload("    - \"Write(~/**)\"\n", " []");
        for (verb, fd) in &cases {
            let (reason, path, _) = decide(verb, fd).unwrap_err();
            assert!(reason.contains("fs.read"), "{reason}");
            assert_eq!(Some(path.as_str()), super::path(verb));
        }
        reload("    - \"Read(~/**)\"\n    - \"Write(~/**)\"\n", " []");
        for (verb, fd) in &cases {
            let (by, _) = decide(verb, fd).expect("Read and Write both permit");
            let rule = by.1.expect("the permit cites a rule");
            assert_eq!(rule.key, "rule:permissions:allow:1", "the Write allow");
        }
        reload(
            "    - \"Read(~/**)\"\n    - \"Write(~/**)\"\n",
            "\n    - \"Read(~/write-needs-read-*)\"",
        );
        for (verb, fd) in &cases {
            let (reason, _, by) = decide(verb, fd).unwrap_err();
            assert!(reason.contains("Read(~/write-needs-read-*)"), "{reason}");
            let rule = by.1.expect("the deny cites the read's rule");
            assert_eq!(rule.key, "rule:permissions:deny:0", "the Read deny");
        }
        assert!(!created.exists());
    }
    #[test]
    fn a_personal_list_that_does_not_parse_answers_no_protection() {
        let set = |e: &[&str]| AttrValue::Set(e.iter().map(|s| s.to_string()).collect());
        assert_eq!(personal_list(None), Some(SensitiveList::empty()));
        assert_eq!(personal_list(Some(&set(&["~bob/x"]))), None);
        assert_eq!(personal_list(Some(&AttrValue::Str("/k".into()))), None);
        let listed = personal_list(Some(&set(&["/srv/k"]))).unwrap();
        let p = protection(
            &Verb::Read {
                path: "/srv/k".into(),
                conversation: None,
                page: None,
            },
            "/srv/k",
            Path::new("/home/u"),
            &SensitiveList::empty(),
            &listed,
        )
        .unwrap();
        assert_eq!(
            (p.list, p.reason.as_str(), p.entry.as_str()),
            (
                maknae_proto::PERSONAL_SENSITIVE_LIST,
                "sensitive: personal /srv/k",
                "/srv/k"
            )
        );
    }

    #[test]
    fn only_the_requesters_own_conversation_contributes_its_personal_list() {
        let id = maknae_proto::ConversationId::parse(&"6".repeat(32)).unwrap();
        let mut rec = crate::conversation::record::opened(id, 1001, "/w".into(), 1, "UNCLASSIFIED");
        rec.sensitive = vec!["~/sentinel-617-a".into(), "/srv/sentinel-617".into()];
        assert_eq!(
            owned_personal(Some(&rec), 1001),
            Some(AttrValue::Set(
                ["/srv/sentinel-617".to_string(), "~/sentinel-617-a".into()].into()
            ))
        );
        assert_eq!(owned_personal(Some(&rec), 1002), None);
        assert_eq!(owned_personal(None, 1001), None);
    }
    #[test]
    fn every_verb_that_carries_a_conversation_is_cited_by_its_noun() {
        let c = || Some("conv-660".to_string());
        let verbs = [
            (
                Verb::FsWrite {
                    path: "/p".into(),
                    content_length: 0,
                    mode: maknae_proto::WriteMode::Existing,
                    conversation: c(),
                },
                "write",
            ),
            (
                Verb::Read {
                    path: "/p".into(),
                    conversation: c(),
                    page: None,
                },
                "read",
            ),
            (
                Verb::FsStat {
                    path: "/p".into(),
                    conversation: c(),
                },
                "stat",
            ),
            (
                Verb::FsList {
                    path: "/p".into(),
                    after: None,
                    conversation: c(),
                },
                "list",
            ),
            (
                Verb::FsMkdir {
                    path: "/p".into(),
                    parents: true,
                    components: vec![],
                    conversation: c(),
                },
                "mkdir",
            ),
            (
                Verb::FsDelete {
                    path: "/p".into(),
                    recursive: true,
                    conversation: c(),
                },
                "delete",
            ),
        ];
        for (verb, noun) in &verbs {
            assert_eq!(citing(verb), Some((*noun, Some("conv-660"))), "{noun}");
            assert_eq!(cited(verb), Some("conv-660"), "{noun}");
        }
        let uncited = Verb::FsMkdir {
            path: "/p".into(),
            parents: true,
            components: vec![],
            conversation: None,
        };
        assert_eq!(citing(&uncited), Some(("mkdir", None)));
        assert_eq!(cited(&uncited), None);
        assert_eq!(citing(&Verb::Ping), None);
    }
    #[tokio::test]
    async fn the_personal_list_is_decided_on_every_path_of_the_request() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let pdp = fixture_pdp(&fx);
        let verb = fx.mkdir(true, vec!["one".into(), "two".into()]);
        let prepared = prepare(verb.clone(), Some(fx.fd()), &fx.root, Lane::Local).unwrap();
        let first = prepared.paths[0].clone();
        let decide = |personal: Option<&AttrValue>| {
            authorize(
                &prepared,
                &verb,
                fx.principal.uid,
                Some(&fx.root),
                &pdp,
                "US",
                None,
                personal,
                &Stamp::Client,
            )
        };
        assert!(decide(None).is_ok());
        assert!(decide(Some(&AttrValue::Set(Default::default()))).is_ok());
        let personal = AttrValue::Set([first.clone()].into());
        let (reason, path, _) = decide(Some(&personal)).unwrap_err();
        assert_eq!(reason, format!("sensitive: personal {first}"));
        assert_eq!(path, first);
    }
    #[tokio::test]
    async fn a_deny_in_place_of_an_unacted_permit_cites_no_rule() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let pdp = fixture_pdp(&fx);
        let verb = fx.mkdir(false, vec!["two".into()]);
        let prepared = prepare(verb.clone(), Some(fx.fd()), &fx.root, Lane::Local).unwrap();
        let (by, _) = authorize(
            &prepared,
            &verb,
            fx.principal.uid,
            Some(&fx.root),
            &pdp,
            "US",
            None,
            None,
            &Stamp::Client,
        )
        .unwrap();
        assert!(by.1.is_some(), "the permit itself cites a rule");
        let (reason, _, by) = authorize(
            &prepared,
            &verb,
            fx.principal.uid,
            Some(&fx.root),
            &pdp,
            "NO-SUCH-SYSTEM",
            None,
            None,
            &Stamp::Client,
        )
        .unwrap_err();
        assert_eq!(reason, "object label unresolved");
        assert_eq!(by, (Some("user"), None));
    }

    fn scope_of(p: &PreparedMutation) -> &MutationScope {
        match &p.granted {
            Granted::Attempt(scope) => scope,
            Granted::Stat(_) | Granted::List => panic!("a stat or a listing grants no attempt"),
        }
    }
    fn stat(path: &Path) -> Verb {
        Verb::FsStat {
            path: path.to_str().unwrap().into(),
            conversation: None,
        }
    }
    async fn stat_answer_on(
        fx: &Fixture,
        pdp: crate::Composition<maknae_authz_basic::HermeticAuthorizer>,
        asked: &Path,
        fd: Option<OwnedFd>,
        sensitive: SensitiveList,
    ) -> (Vec<u8>, Vec<AuditRecord>) {
        answer_stamped(fx, pdp, &stat(asked), fd, sensitive, &Stamp::Client).await
    }
    async fn answer_stamped(
        fx: &Fixture,
        pdp: crate::Composition<maknae_authz_basic::HermeticAuthorizer>,
        verb: &Verb,
        fd: Option<OwnedFd>,
        sensitive: SensitiveList,
        stamp: &Stamp<'_>,
    ) -> (Vec<u8>, Vec<AuditRecord>) {
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let fds = maknae_io::DelegatedFds::new(1);
        if let Some(fd) = fd {
            fds.push(fd);
        }
        let emit = Arc::new(Recorder::default());
        let (mut client, mut server) = tokio::io::duplex(65536);
        assert!(
            handle(
                &mut server,
                verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                Arc::new(pdp),
                emit.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &Seq::new(),
                record(),
                Duration::from_secs(10),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                stamp,
                Arc::new(sensitive),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await
        );
        drop(server);
        let frame = maknae_proto::read_frame_of_class(
            &mut client,
            maknae_proto::FrameClass::Attempt,
            &maknae_proto::FrameCaps {
                control: 0,
                attempt: maknae_proto::ATTEMPT_RESPONSE_MAX,
                prompt: 0,
                launch_input: 0,
            },
        )
        .await
        .expect("one answer frame");
        let records = emit.0.lock().unwrap().clone();
        (frame.to_vec(), records)
    }
    async fn stat_answer(fx: &Fixture, asked: &Path) -> (Vec<u8>, Vec<AuditRecord>) {
        let fd = maknae_io::open_path_for_stat(asked).ok();
        stat_answer_on(fx, fixture_pdp(fx), asked, fd, SensitiveList::empty()).await
    }
    fn stat_payload(frame: &[u8]) -> Payload {
        match maknae_proto::decode_response(frame).unwrap().result {
            RespResult::Ok(p) => p,
            RespResult::Err(e) => panic!("refused: {e:?}"),
        }
    }
    fn uniform_refusal() -> Vec<u8> {
        maknae_proto::encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::Unauthorized,
                message: "not authorized".into(),
            }),
            None,
        ))
        .unwrap()
    }
    #[tokio::test]
    async fn stat_of_a_regular_file_is_served_after_its_permit_is_recorded() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = fx.root.join("stat-161-file");
        std::fs::write(&file, b"maknae-161-stat").unwrap();
        let when = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_161);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(when)
            .unwrap();
        let (frame, records) = stat_answer(&fx, &file).await;
        assert_eq!(
            stat_payload(&frame),
            Payload::Stat(maknae_proto::StatView {
                size: 15,
                mtime_secs: 1_700_000_161,
                kind: maknae_proto::StatKind::File,
            })
        );
        let (last, _) = intent_and_completion(&records);
        assert_eq!(last.outcome.result, "permit");
        assert_eq!(last.object.as_deref(), file.to_str());
        let meta = last
            .mutation
            .as_ref()
            .expect("the permit carries its label");
        assert_eq!(
            meta.label,
            Some(maknae_audit_append::LabelAudit {
                level: "UNCLASSIFIED".into(),
                categories: Vec::new(),
            })
        );
        assert_eq!(meta.operation, Some(MutationOperation::Read));
        assert_eq!(
            meta.authorized_paths,
            vec![file.to_str().unwrap().to_string()]
        );
    }
    #[tokio::test]
    async fn stat_of_a_symlink_reports_the_link() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let target = fx.root.join("stat-161-target");
        std::fs::write(&target, b"never-followed").unwrap();
        let link = fx.root.join("stat-161-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let (frame, records) = stat_answer(&fx, &link).await;
        match stat_payload(&frame) {
            Payload::Stat(maknae_proto::StatView { size, kind, .. }) => {
                assert_eq!(kind, maknae_proto::StatKind::Symlink);
                assert_eq!(size, target.as_os_str().len() as u64);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(records.last().unwrap().object.as_deref(), link.to_str());
    }
    #[tokio::test]
    async fn stat_of_a_directory_is_served() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("stat-161-dir");
        std::fs::create_dir_all(dir.join("child")).unwrap();
        let (frame, _) = stat_answer(&fx, &dir).await;
        assert!(matches!(
            stat_payload(&frame),
            Payload::Stat(maknae_proto::StatView {
                kind: maknae_proto::StatKind::Directory,
                ..
            })
        ));
    }
    #[tokio::test]
    async fn stat_of_a_fifo_reports_other() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let fifo = fx.root.join("stat-161-fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let (frame, _) = stat_answer(&fx, &fifo).await;
        assert!(matches!(
            stat_payload(&frame),
            Payload::Stat(maknae_proto::StatView {
                kind: maknae_proto::StatKind::Other,
                ..
            })
        ));
    }
    #[tokio::test]
    async fn stat_of_a_hard_linked_file_is_refused_uniformly() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = fx.root.join("stat-161-linked");
        std::fs::write(&file, b"two names").unwrap();
        std::fs::hard_link(&file, fx.root.join("stat-161-alias")).unwrap();
        let (frame, records) = stat_answer(&fx, &file).await;
        assert_eq!(frame, uniform_refusal());
        assert!(
            records
                .last()
                .unwrap()
                .outcome
                .reason
                .contains("stat evidence refused"),
            "{:?}",
            records.last().unwrap().outcome.reason
        );
    }
    #[tokio::test]
    async fn stat_of_an_unlinked_object_is_refused_uniformly_as_a_changed_path() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = fx.root.join("stat-161-unlinked");
        std::fs::write(&file, b"x").unwrap();
        let held = maknae_io::open_path_for_stat(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        let (frame, trail) = stat_answer_on(
            &fx,
            fixture_pdp(&fx),
            &file,
            Some(held),
            SensitiveList::empty(),
        )
        .await;
        assert_eq!(frame, uniform_refusal());
        let reason = &trail.last().unwrap().outcome.reason;
        assert!(reason.contains("mutation path changed"), "{reason}");
    }
    #[tokio::test]
    async fn stat_of_missing_denied_and_os_refused_render_alike() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let missing = fx.root.join("stat-161-missing");
        let (missing_frame, missing_trail) = stat_answer(&fx, &missing).await;
        let shut = fx.root.join("stat-161-shut");
        std::fs::create_dir(&shut).unwrap();
        let inside = shut.join("inside");
        std::fs::write(&inside, b"x").unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let os_refused = if nix::unistd::geteuid().is_root() {
            eprintln!(
                "SKIP stat_of_missing_denied_and_os_refused_render_alike: the os-refused case needs a non-root euid"
            );
            None
        } else {
            assert!(maknae_io::open_path_for_stat(&inside).is_err());
            Some(stat_answer(&fx, &inside).await)
        };
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        let denied = fx.root.join("stat-161-denied");
        std::fs::write(&denied, b"x").unwrap();
        let pdp = fixture_pdp(&fx);
        std::fs::write(
            fx.root.join("authz.yaml"),
            "schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"Read(~/stat-161-denied)\"\n",
        )
        .unwrap();
        pdp.baseline().reload_from_file().unwrap();
        let fd = maknae_io::open_path_for_stat(&denied).ok();
        assert!(
            fd.is_some(),
            "the denied file exists and the subject opens it"
        );
        let (denied_frame, denied_trail) =
            stat_answer_on(&fx, pdp, &denied, fd, SensitiveList::empty()).await;
        assert_eq!(missing_frame, uniform_refusal());
        assert_eq!(denied_frame, missing_frame);
        if let Some((frame, _)) = &os_refused {
            assert_eq!(frame, &missing_frame);
        }
        use maknae_config::ClassificationPolicy;
        let aus = &maknae_classification_aus::AusPspf;
        let mut foreign = maknae_config::Ceiling::baseline_for(aus);
        foreign.classification = aus.level_of("TOP SECRET").unwrap();
        let ceilinged = fx.root.join("stat-161-ceilinged");
        std::fs::write(&ceilinged, b"x").unwrap();
        let (ceiling_frame, ceiling_trail) = stat_answer_on(
            &fx,
            fixture_pdp_with(
                &fx,
                "schema_version: 1\nsensitive: []\n",
                crate::CeilingAuthorizer::new(foreign, &maknae_config::BasicPolicy),
            ),
            &ceilinged,
            maknae_io::open_path_for_stat(&ceilinged).ok(),
            SensitiveList::empty(),
        )
        .await;
        std::fs::create_dir(fx.root.join(".ssh")).unwrap();
        std::fs::write(fx.root.join(".ssh/id_rsa"), b"x").unwrap();
        std::os::unix::fs::symlink(fx.root.join(".ssh"), fx.root.join("proj")).unwrap();
        let aliased = fx.root.join("proj/id_rsa");
        let host = "schema_version: 1\nsensitive:\n  - \"~/.ssh/**\"\n";
        let (alias_frame, alias_trail) = stat_answer_on(
            &fx,
            fixture_pdp_with(
                &fx,
                host,
                crate::CeilingAuthorizer::new(
                    maknae_config::Ceiling::baseline_for(&maknae_config::BasicPolicy),
                    &maknae_config::BasicPolicy,
                ),
            ),
            &aliased,
            maknae_io::open_path_for_stat(&aliased).ok(),
            SensitiveList::empty(),
        )
        .await;
        assert_eq!(ceiling_frame, missing_frame);
        assert_eq!(alias_frame, missing_frame);
        let reason = |t: &[AuditRecord]| t.last().unwrap().outcome.reason.clone();
        assert!(
            reason(&ceiling_trail).contains("not a level of the US system"),
            "{}",
            reason(&ceiling_trail)
        );
        assert_eq!(reason(&alias_trail), "sensitive: host ~/.ssh/**");
        assert_eq!(
            alias_trail.last().unwrap().object.as_deref(),
            fx.root.join(".ssh/id_rsa").to_str(),
            "refused on the kernel-reported path"
        );
        assert_eq!(reason(&missing_trail), "stat descriptor missing");
        assert!(
            reason(&denied_trail).contains("Read(~/stat-161-denied)"),
            "{}",
            reason(&denied_trail)
        );
    }
    fn euid_is_hobi(uid: u32) -> Result<Option<maknae_io::HostAccount>, String> {
        Ok(
            (uid == nix::unistd::geteuid().as_raw()).then(|| maknae_io::HostAccount {
                uid,
                name: "hobi-svc".into(),
                primary_gid: uid,
                shell: "/usr/sbin/nologin".into(),
                dir: "/var/empty".into(),
                named_groups: Vec::new(),
            }),
        )
    }
    /// A composition whose agent `hobi` is the test euid, granted its whole home.
    fn hobi_pdp(fx: &Fixture) -> crate::Composition<maknae_authz_basic::HermeticAuthorizer> {
        agent_pdp(
            fx,
            "etc-628",
            crate::test_fixtures::READ_POLICY,
            Some("schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n"),
        )
    }
    /// A composition whose agent `hobi` is the test euid, under `host` and its own `policy`.
    fn agent_pdp(
        fx: &Fixture,
        dir: &str,
        host: &str,
        policy: Option<&str>,
    ) -> crate::Composition<maknae_authz_basic::HermeticAuthorizer> {
        let config = fx.root.join(dir);
        std::fs::create_dir_all(&config).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o750)).unwrap();
        let paths = maknae_authz_basic::PolicyPaths::in_dir(&config);
        crate::test_fixtures::write_0640(&paths.authz, host);
        crate::test_fixtures::write_empty_sensitive(&config);
        let uid = fx.principal.uid;
        crate::test_fixtures::write_agent(&config, "hobi", "hobi-svc", uid, "user");
        if let Some(policy) = policy {
            crate::test_fixtures::write_agent_policy(&config, "hobi", policy);
        }
        let baseline = maknae_authz_basic::HermeticAuthorizer::new(
            paths,
            maknae_config::Principal {
                name: "operator".into(),
                uid: uid.wrapping_add(1),
            },
            maknae_config::TargetRequired {
                owner: None,
                mode_mask: Some(0o022),
                nlink_exactly_one: false,
                regular_file: true,
                max_bytes: None,
            },
            maknae_crypto::sha256,
        )
        .unwrap();
        baseline.set_hosts(maknae_authz_basic::HostLookups {
            account: euid_is_hobi,
            ..crate::test_fixtures::HOBI_HOSTS
        });
        baseline.reload_from_file().unwrap();
        let us = &maknae_config::BasicPolicy;
        crate::Composition::new(
            baseline,
            crate::CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(us), us),
        )
    }
    #[tokio::test]
    async fn a_partition_denial_is_the_uniform_refusal_not_protected() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = |partition: &str| {
            let dir = fx.root.join("tasks").join(partition);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("sentinel-628");
            std::fs::write(&file, b"maknae-628").unwrap();
            file
        };
        let (mine, theirs) = (file("users/1000"), file("users/1001"));
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let task = crate::handler::TaskStamp {
            id: maknae_proto::TaskId([7; 16]),
            tasker: "uid:1000".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        };
        let cited = Stamp::Agent {
            agent: &hobi,
            task: Some(&task),
        };
        let uncited = Stamp::Agent {
            agent: &hobi,
            task: None,
        };
        let ask_with = |verb: Verb, fd: std::io::Result<OwnedFd>, stamp| {
            let (fd, pdp, fx) = (Some(fd.unwrap()), hobi_pdp(&fx), &fx);
            async move { answer_stamped(fx, pdp, &verb, fd, SensitiveList::empty(), stamp).await }
        };
        let ask =
            |path: &Path, stamp| ask_with(stat(path), maknae_io::open_path_for_stat(path), stamp);
        let (own, _) = ask(&mine, &cited).await;
        assert!(
            matches!(stat_payload(&own), Payload::Stat(_)),
            "the role grants the agent its home, and its own partition is served"
        );
        let reason = |t: &[AuditRecord]| t.last().unwrap().outcome.reason.clone();
        let (other, trail) = ask(&theirs, &cited).await;
        assert_eq!(other, uniform_refusal());
        assert_eq!(
            reason(&trail),
            "partition: the path is in another tasker's partition"
        );
        let (bare, trail) = ask(&mine, &uncited).await;
        assert_eq!(bare, uniform_refusal());
        assert_eq!(reason(&trail), "partition: the request cites no task");
        let other = "partition: the path is in another tasker's partition";
        let read = Verb::Read {
            path: theirs.to_str().unwrap().into(),
            conversation: None,
            page: None,
        };
        let (read, trail) =
            ask_with(read, maknae_io::open_path_for_delegation(&theirs), &cited).await;
        assert_eq!(read, uniform_refusal());
        assert_eq!(reason(&trail), other);
        let dir = theirs.parent().unwrap();
        let (list, trail) = ask_with(
            list_verb(dir, None),
            maknae_io::open_directory_for_delegation(dir),
            &cited,
        )
        .await;
        assert_eq!(list, uniform_refusal());
        assert_eq!(reason(&trail), other);
    }
    #[test]
    fn listing_the_partitions_root_shows_only_the_current_partition() {
        let fx = Fixture::new();
        let users = fx.root.join("tasks/users");
        let decider = |task| crate::listing::Decider {
            authorizer: Arc::new(hobi_pdp(&fx)),
            verb: list_verb(&users, None),
            uid: fx.principal.uid,
            mutating: mutating().clone(),
            home: fx.root.clone(),
            facts: None,
            personal: None,
            stamped: Some((maknae_config::AgentId::parse("hobi").unwrap(), task)),
        };
        let shown = |d: &crate::listing::Decider<_>| -> Vec<&str> {
            ["1000", "1001", "10000"]
                .into_iter()
                .filter(|name| d.permits(users.join(name).to_str().unwrap()))
                .collect()
        };
        let cited = decider(Some(crate::handler::TaskStamp {
            id: maknae_proto::TaskId([7; 16]),
            tasker: "agent:jin".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        }));
        assert_eq!(shown(&cited), ["1000"]);
        assert!(shown(&decider(None)).is_empty());
    }
    #[test]
    fn an_agent_on_the_tasks_right_alone_may_make_its_own_partition_root() {
        let fx = Fixture::new();
        let pdp = agent_pdp(
            &fx,
            "etc-663",
            "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n",
            None,
        );
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let mkdir = |root: &str, parent: &str, name: &str, personal: Option<&AttrValue>| {
            let parent = fx.root.join("tasks").join(parent);
            std::fs::create_dir_all(parent.join(name)).unwrap();
            let verb = Verb::FsMkdir {
                path: parent.join(name).to_str().unwrap().into(),
                parents: false,
                components: vec![name.into()],
                conversation: Some("conv-663".into()),
            };
            let fd: OwnedFd = std::fs::File::open(&parent).unwrap().into();
            let prepared = prepare(verb.clone(), Some(fd), &fx.root, Lane::Local).unwrap();
            let task = crate::handler::TaskStamp {
                id: maknae_proto::TaskId([6; 16]),
                tasker: "uid:1004".into(),
                root: root.into(),
                start: 0,
                run: 1,
            };
            let stamp = Stamp::Agent {
                agent: &hobi,
                task: Some(&task),
            };
            authorize(
                &prepared,
                &verb,
                fx.principal.uid,
                Some(&fx.root),
                &pdp,
                "US",
                None,
                personal,
                &stamp,
            )
            .map(|_| ())
            .map_err(|(reason, path, _)| (reason, path))
        };
        assert_eq!(mkdir("users/1004", "users", "1004", None), Ok(()));
        assert_eq!(mkdir("agents/jin", "agents", "jin", None), Ok(()));
        let theirs = fx.root.join("tasks/users/31337");
        assert_eq!(
            mkdir("users/1004", "users", "31337", None),
            Err((
                "partition: the path is in another tasker's partition".into(),
                theirs.to_str().unwrap().into()
            ))
        );
        let users = fx.root.join("tasks/users");
        let listed = users.to_str().unwrap().to_string();
        let personal = AttrValue::Set([listed.clone()].into_iter().collect());
        assert_eq!(
            mkdir("users/1004", "users", "1004", Some(&personal)),
            Err((
                format!("fs.mkdir needs fs.read: sensitive: personal {listed}"),
                listed
            ))
        );
    }
    #[tokio::test]
    async fn stat_of_a_protected_path_answers_protected() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = fx.root.join("stat-161-protected");
        std::fs::write(&file, b"x").unwrap();
        let entry = file.to_str().unwrap().to_string();
        let host = || SensitiveList::from_entries(std::slice::from_ref(&entry)).unwrap();
        let want = maknae_proto::encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::Protected,
                message: maknae_proto::protected_message(maknae_proto::HOST_SENSITIVE_LIST, &entry),
            }),
            None,
        ))
        .unwrap();
        let armed = maknae_io::open_path_for_stat(&file).ok();
        assert!(armed.is_some());
        let (frame, trail) = stat_answer_on(&fx, fixture_pdp(&fx), &file, armed, host()).await;
        assert_eq!(frame, want);
        assert_eq!(
            trail.last().unwrap().outcome.reason,
            format!("sensitive: host {entry}")
        );
        let (unarmed, _) = stat_answer_on(&fx, fixture_pdp(&fx), &file, None, host()).await;
        assert_eq!(unarmed, want, "the answer depends only on the path");
    }
    #[tokio::test]
    async fn a_stat_descriptor_that_confers_write_is_refused_and_linux_requires_o_path() {
        let fx = Fixture::new();
        let file = fx.root.join("stat-161-held");
        std::fs::write(&file, b"x").unwrap();
        let held = maknae_io::open_path_for_stat(&file).unwrap();
        maknae_io::refuse_access_bearing(held.as_fd(), &file)
            .expect("the subject's stat descriptor confers no write");
        #[cfg(target_os = "linux")]
        {
            let flags = nix::fcntl::fcntl(held.as_fd(), nix::fcntl::FcntlArg::F_GETFL).unwrap();
            assert!(nix::fcntl::OFlag::from_bits_retain(flags).contains(nix::fcntl::OFlag::O_PATH));
        }
        assert!(prepare(stat(&file), Some(held), &fx.root, Lane::Local).is_ok());
        let writable: OwnedFd = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&file)
            .unwrap()
            .into();
        let refused = prepare(stat(&file), Some(writable), &fx.root, Lane::Local)
            .err()
            .unwrap();
        assert!(
            refused.contains("confers access beyond location"),
            "{refused}"
        );
        #[cfg(target_os = "linux")]
        assert!(prepare(
            stat(&file),
            Some(std::fs::File::open(&file).unwrap().into()),
            &fx.root,
            Lane::Local
        )
        .err()
        .unwrap()
        .contains("confers access beyond location"));
        assert_eq!(
            prepare(stat(&file), None, &fx.root, Lane::Local)
                .err()
                .as_deref(),
            Some("stat descriptor missing")
        );
    }
    async fn bounded<T>(exchange: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .expect("the exchange ends within its bound")
    }
    fn list_verb(path: &Path, after: Option<&str>) -> Verb {
        Verb::FsList {
            path: path.to_str().unwrap().into(),
            after: after.map(str::to_string),
            conversation: None,
        }
    }
    fn caps() -> maknae_proto::FrameCaps {
        maknae_proto::FrameCaps {
            control: 0,
            attempt: maknae_proto::ATTEMPT_RESPONSE_MAX,
            prompt: 0,
            launch_input: 0,
        }
    }
    fn whole_listing(granted: &str) -> Vec<maknae_proto::ListChunk> {
        let held = maknae_io::open_directory_for_delegation(Path::new(granted)).unwrap();
        let listing = maknae_io::list_delegated_directory(
            held.as_fd(),
            Path::new(granted),
            maknae_proto::LIST_RECEIVE_MAX,
        )
        .unwrap();
        vec![maknae_proto::ListChunk {
            entries: listing
                .entries
                .into_iter()
                .map(|e| maknae_proto::ListEntry {
                    name: e.name,
                    dir: e.dir,
                })
                .collect(),
            last: true,
            dropped: listing.dropped,
            unlisted: false,
            vanished: 0,
        }]
    }
    /// Drives `handle` for an `fs.list`, playing the subject with `chunks`; returns every
    /// frame the kernel sent.
    #[allow(clippy::too_many_arguments)]
    async fn list_on<A, E>(
        fx: &Fixture,
        pdp: A,
        verb: Verb,
        fd: Option<OwnedFd>,
        sensitive: SensitiveList,
        emit: Arc<E>,
        chunks: impl FnOnce(&maknae_proto::MutationGrant) -> Vec<maknae_proto::ListChunk>,
    ) -> Vec<Vec<u8>>
    where
        A: Authorizer + Send + Sync + 'static,
        E: AuditEmit + Send + Sync + 'static,
    {
        list_on_with(
            fx,
            pdp,
            verb,
            fd,
            sensitive,
            emit,
            AttemptCaps::default(),
            maknae_config::transport_from_section(None).unwrap(),
            chunks,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn list_on_with<A, E>(
        fx: &Fixture,
        pdp: A,
        verb: Verb,
        fd: Option<OwnedFd>,
        sensitive: SensitiveList,
        emit: Arc<E>,
        attempt_caps: AttemptCaps,
        cfg: TransportConfig,
        chunks: impl FnOnce(&maknae_proto::MutationGrant) -> Vec<maknae_proto::ListChunk>,
    ) -> Vec<Vec<u8>>
    where
        A: Authorizer + Send + Sync + 'static,
        E: AuditEmit + Send + Sync + 'static,
    {
        let fds = maknae_io::DelegatedFds::new(1);
        if let Some(fd) = fd {
            fds.push(fd);
        }
        let (mut client, mut server) = tokio::io::duplex(1 << 20);
        let kernel = async {
            assert!(
                handle(
                    &mut server,
                    &verb,
                    fx.principal.uid,
                    Lane::Local,
                    &fds,
                    Arc::new(pdp),
                    emit,
                    Ok(fx.root.clone()),
                    &cfg,
                    &Seq::new(),
                    record(),
                    Duration::from_secs(10),
                    attempt_caps,
                    "US",
                    Arc::new(crate::conversation::mem_store::MemStore::default()),
                    &Stamp::Client,
                    Arc::new(sensitive),
                    tokio::time::Instant::now(),
                    test_mutations(),
                    &mut unstopped(),
                )
                .await
            );
            drop(server);
        };
        let subject = async {
            let mut frames = Vec::new();
            let Ok(first) = maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await
            else {
                return frames;
            };
            frames.push(first.to_vec());
            let RespResult::Ok(Payload::MutationAttempt(grant)) =
                maknae_proto::decode_response(&first).unwrap().result
            else {
                return frames;
            };
            for chunk in chunks(&grant) {
                let body = maknae_proto::encode_list_chunk(&chunk).unwrap();
                maknae_proto::write_frame(&mut client, maknae_proto::FrameClass::Attempt, &body)
                    .await
                    .unwrap();
                let Ok(reply) = maknae_proto::read_frame_of_class(
                    &mut client,
                    maknae_proto::FrameClass::Attempt,
                    &caps(),
                )
                .await
                else {
                    break;
                };
                frames.push(reply.to_vec());
                if maknae_proto::decode_response(&reply).unwrap().result
                    != RespResult::Ok(Payload::ListContinue)
                {
                    break;
                }
            }
            frames
        };
        bounded(async { tokio::join!(kernel, subject) }).await.1
    }
    fn granted_page(frames: &[Vec<u8>]) -> maknae_proto::ListGrant {
        match maknae_proto::decode_response(frames.last().expect("a frame"))
            .unwrap()
            .result
        {
            RespResult::Ok(Payload::ListGrant(page)) => page,
            other => panic!("no page: {other:?}"),
        }
    }
    fn names_of(page: &maknae_proto::ListGrant) -> Vec<&str> {
        page.entries.iter().map(|e| e.name.as_str()).collect()
    }
    fn grant_path(grant: &maknae_proto::MutationGrant) -> String {
        match &grant.scope {
            MutationScope::Exact {
                path,
                effect: ReportedEffect::ReadFile,
            } => path.clone(),
            other => panic!("a listing grant names its directory: {other:?}"),
        }
    }
    fn us_ceiling() -> crate::CeilingAuthorizer {
        crate::CeilingAuthorizer::new(
            maknae_config::Ceiling::baseline_for(&maknae_config::BasicPolicy),
            &maknae_config::BasicPolicy,
        )
    }
    const LIST_HOST: &str =
        "schema_version: 1\nsensitive:\n  - \"~/.ssh/**\"\n  - \"~/.docker/config.json\"\n";
    fn deny_read(
        fx: &Fixture,
        pdp: &crate::Composition<maknae_authz_basic::HermeticAuthorizer>,
        rule: &str,
    ) {
        std::fs::write(
            fx.root.join("authz.yaml"),
            format!("schema_version: 1\npermissions:\n  allow:\n    - \"Read(~/**)\"\n  deny:\n    - \"{rule}\"\n"),
        )
        .unwrap();
        pdp.baseline().reload_from_file().unwrap();
    }
    #[tokio::test]
    async fn a_listing_withholds_protected_and_denied_entries_silently() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        std::fs::create_dir_all(fx.root.join(".ssh")).unwrap();
        std::fs::write(fx.root.join(".ssh/id_rsa"), b"k").unwrap();
        std::fs::create_dir_all(fx.root.join(".docker")).unwrap();
        std::fs::write(fx.root.join(".docker/config.json"), b"t").unwrap();
        std::fs::write(fx.root.join(".docker/daemon-161.json"), b"d").unwrap();
        std::fs::write(fx.root.join("notes-161.txt"), b"n").unwrap();
        std::fs::write(fx.root.join("denied-161.txt"), b"x").unwrap();
        let fx = &fx;
        let listed = |pdp, dir: &Path| {
            let fd = maknae_io::open_directory_for_delegation(dir).ok();
            let emit = Arc::new(Recorder::default());
            let verb = list_verb(dir, None);
            async move {
                let frames = list_on(
                    fx,
                    pdp,
                    verb,
                    fd,
                    SensitiveList::empty(),
                    emit.clone(),
                    |g| whole_listing(&grant_path(g)),
                )
                .await;
                let trail = emit.0.lock().unwrap().clone();
                (granted_page(&frames), trail)
            }
        };
        let pdp = fixture_pdp_with(fx, LIST_HOST, us_ceiling());
        deny_read(fx, &pdp, "Read(~/denied-161.txt)");
        let (home, trail) = listed(pdp, &fx.root).await;
        let names = names_of(&home);
        assert!(names.contains(&"notes-161.txt"), "{names:?}");
        assert!(names.contains(&".docker"), "{names:?}");
        assert!(
            !names.contains(&".ssh"),
            "a protected entry is absent: {names:?}"
        );
        assert!(
            !names.contains(&"denied-161.txt"),
            "a denied entry is absent: {names:?}"
        );
        assert!(home.entries.iter().any(|e| e.name == ".docker" && e.dir));
        assert!(!home.truncated);
        let last = trail.last().unwrap();
        assert_eq!(last.outcome.result, "permit");
        assert!(
            last.outcome.reason.contains(" 2 withheld"),
            "{}",
            last.outcome.reason
        );

        let pdp = fixture_pdp_with(fx, LIST_HOST, us_ceiling());
        let (docker, _) = listed(pdp, &fx.root.join(".docker")).await;
        assert_eq!(names_of(&docker), ["daemon-161.json"]);
    }
    #[tokio::test]
    async fn the_released_result_has_no_total_and_follows_its_record() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("paged-161");
        std::fs::create_dir(&dir).unwrap();
        for n in ["a", "b", "c"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        let emit = Arc::new(Recorder::default());
        let frames = list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, Some("a")),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            |g| whole_listing(&grant_path(g)),
        )
        .await;
        assert_eq!(names_of(&granted_page(&frames)), ["b", "c"]);
        let value: ciborium::Value =
            ciborium::from_reader(frames.last().unwrap().as_slice()).unwrap();
        let rendered = format!("{value:?}");
        assert!(
            !rendered.contains("total") && !rendered.contains("withheld"),
            "{rendered}"
        );
        let trail = emit.0.lock().unwrap().clone();
        let (intent, done) = intent_and_completion(&trail);
        assert_eq!(
            intent.mutation.as_ref().unwrap().operation,
            Some(MutationOperation::Read)
        );
        assert_eq!(intent.object.as_deref(), dir.to_str());
        assert_eq!(
            intent.mutation.as_ref().unwrap().requested_after.as_deref(),
            Some("a"),
            "the cursor is recorded on the intent"
        );
        assert_eq!(
            done.mutation.as_ref().unwrap().intent_seq,
            intent.seq,
            "the page's record completes its intent"
        );
        assert!(
            done.outcome.reason.contains("1 skipped by the cursor"),
            "{}",
            done.outcome.reason
        );
    }
    #[tokio::test]
    async fn every_reported_name_is_decided_by_the_composition() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("counted-161");
        std::fs::create_dir(&dir).unwrap();
        let counted = Counting {
            pdp: fixture_pdp(&fx),
            calls: Arc::default(),
        };
        let calls = Arc::clone(&counted.calls);
        let names: Vec<String> = (0..5).map(|i| format!("e{i}")).collect();
        let chunk = maknae_proto::ListChunk {
            entries: names
                .iter()
                .map(|n| maknae_proto::ListEntry {
                    name: n.clone(),
                    dir: false,
                })
                .collect(),
            last: true,
            dropped: 0,
            unlisted: false,
            vanished: 0,
        };
        let frames = list_on(
            &fx,
            counted,
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            Arc::new(Recorder::default()),
            |_| vec![chunk],
        )
        .await;
        assert_eq!(names_of(&granted_page(&frames)), names);
        let asked = calls.lock().unwrap().clone();
        let want: Vec<String> = std::iter::once(dir.to_str().unwrap().to_string())
            .chain(
                names
                    .iter()
                    .map(|n| dir.join(n).to_str().unwrap().to_string()),
            )
            .collect();
        assert_eq!(asked, want, "the directory, then each reported name once");
    }
    struct Counting<P> {
        pdp: P,
        calls: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl<P: Authorizer> Authorizer for Counting<P> {
        fn decide(&self, request: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(request).verdict
        }
        fn decide_reporting_role(
            &self,
            request: &maknae_security::Request,
        ) -> (maknae_security::Verdict, Option<&'static str>) {
            self.decide_cited(request).into()
        }
        fn decide_cited(&self, request: &maknae_security::Request) -> maknae_security::Decided {
            self.decide_cited_all(std::slice::from_ref(request))
                .pop()
                .unwrap()
        }
        fn decide_cited_all(
            &self,
            requests: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            for r in requests {
                if let Some(AttrValue::Str(p)) = r.resource.0.get("path") {
                    self.calls.lock().unwrap().push(p.clone());
                }
            }
            self.pdp.decide_cited_all(requests)
        }
    }
    #[tokio::test]
    async fn a_denied_directory_and_a_missing_one_render_alike() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let once = |pdp, dir: &Path| {
            let fd = maknae_io::open_directory_for_delegation(dir).ok();
            let emit = Arc::new(Recorder::default());
            let verb = list_verb(dir, None);
            let fx = &fx;
            async move {
                let frames = list_on(
                    fx,
                    pdp,
                    verb,
                    fd,
                    SensitiveList::empty(),
                    emit.clone(),
                    |_| panic!("a refused listing grants nothing"),
                )
                .await;
                assert_eq!(frames.len(), 1);
                (frames[0].clone(), last_reason(&emit))
            }
        };
        let (missing, missing_why) = once(fixture_pdp(&fx), &fx.root.join("missing-161")).await;
        let denied = fx.root.join("denied-dir-161");
        std::fs::create_dir(&denied).unwrap();
        let pdp = fixture_pdp(&fx);
        deny_read(&fx, &pdp, "Read(~/denied-dir-161)");
        let (refused, denied_why) = once(pdp, &denied).await;
        assert_eq!(missing, uniform_refusal());
        assert_eq!(refused, missing);
        assert_eq!(missing_why, "list descriptor missing");
        assert!(
            denied_why.contains("Read(~/denied-dir-161)"),
            "{denied_why}"
        );
        if nix::unistd::geteuid().is_root() {
            eprintln!(
                "SKIP a_denied_directory_and_a_missing_one_render_alike: the os-refused case needs a non-root euid"
            );
            return;
        }
        let shut = fx.root.join("shut-161");
        std::fs::create_dir_all(shut.join("inner")).unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (os_refused, _) = once(fixture_pdp(&fx), &shut.join("inner")).await;
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(os_refused, missing);
    }
    #[tokio::test]
    async fn a_listing_through_a_symlinked_directory_into_a_protected_region_releases_nothing() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        std::fs::create_dir(fx.root.join(".ssh")).unwrap();
        std::fs::write(fx.root.join(".ssh/id_rsa"), b"k").unwrap();
        std::fs::create_dir(fx.root.join("proj")).unwrap();
        std::os::unix::fs::symlink(fx.root.join(".ssh"), fx.root.join("proj/keys")).unwrap();
        let keys = fx.root.join("proj/keys");
        let emit = Arc::new(Recorder::default());
        let frames = list_on(
            &fx,
            fixture_pdp_with(&fx, LIST_HOST, us_ceiling()),
            list_verb(&keys, None),
            maknae_io::open_directory_for_delegation(&keys).ok(),
            SensitiveList::empty(),
            emit.clone(),
            |_| panic!("nothing is granted through the link"),
        )
        .await;
        assert_eq!(frames, [uniform_refusal()]);
        let last = emit.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last.outcome.reason, "sensitive: host ~/.ssh/**");
        assert_eq!(last.object.as_deref(), fx.root.join(".ssh").to_str());
    }
    #[tokio::test]
    async fn a_listing_of_a_protected_directory_answers_protected() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let ssh = fx.root.join(".ssh");
        std::fs::create_dir(&ssh).unwrap();
        let host = || SensitiveList::from_entries(&["~/.ssh/**".to_string()]).unwrap();
        let want = maknae_proto::encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::Protected,
                message: maknae_proto::protected_message(
                    maknae_proto::HOST_SENSITIVE_LIST,
                    "~/.ssh/**",
                ),
            }),
            None,
        ))
        .unwrap();
        for fd in [maknae_io::open_directory_for_delegation(&ssh).ok(), None] {
            let frames = list_on(
                &fx,
                fixture_pdp(&fx),
                list_verb(&ssh, None),
                fd,
                host(),
                Arc::new(Recorder::default()),
                |_| panic!("a protected directory is never granted"),
            )
            .await;
            assert_eq!(
                frames,
                std::slice::from_ref(&want),
                "armed or not, the answer is the path's"
            );
        }
    }
    #[test]
    fn the_daemon_never_opens_the_listed_directory() {
        let fx = Fixture::new();
        let held = maknae_io::open_directory_for_delegation(&fx.root).unwrap();
        #[cfg(target_os = "linux")]
        {
            let flags = nix::fcntl::fcntl(held.as_fd(), nix::fcntl::FcntlArg::F_GETFL).unwrap();
            assert!(nix::fcntl::OFlag::from_bits_retain(flags).contains(nix::fcntl::OFlag::O_PATH));
        }
        let verb = list_verb(&fx.root, None);
        let prepared = prepare(verb.clone(), Some(held), &fx.root, Lane::Local).unwrap();
        assert!(matches!(prepared.granted, Granted::List));
        assert_eq!(prepared.paths, [fx.root.to_str().unwrap()]);
        assert_eq!(prepared.kind, FsOperation::Read);
        let readable: OwnedFd = std::fs::File::open(&fx.root).unwrap().into();
        let refused = prepare(verb.clone(), Some(readable), &fx.root, Lane::Local)
            .err()
            .unwrap();
        assert!(
            refused.starts_with("list evidence refused")
                && refused.contains("confers access beyond location"),
            "{refused}"
        );
        let file = fx.root.join("not-a-dir-161");
        std::fs::write(&file, b"x").unwrap();
        assert!(prepare(
            verb.clone(),
            Some(maknae_io::open_path_for_delegation(&file).unwrap()),
            &fx.root,
            Lane::Local
        )
        .err()
        .unwrap()
        .starts_with("list evidence refused"));
        assert_eq!(
            prepare(verb, None, &fx.root, Lane::Local).err().as_deref(),
            Some("list descriptor missing")
        );
    }
    struct FailFrom(std::sync::Mutex<Vec<AuditRecord>>, usize);
    impl AuditEmit for FailFrom {
        fn emit(
            &self,
            record: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            let mut held = self.0.lock().unwrap();
            let ok = held.len() < self.1;
            if ok {
                held.push(record.clone());
            }
            async move {
                if ok {
                    Ok(())
                } else {
                    Err(maknae_audit_append::AuditError::WritePrimary("full".into()))
                }
            }
        }
    }
    #[tokio::test]
    async fn nothing_is_released_before_its_record_lands() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("unrecorded-161");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("listed-161"), b"x").unwrap();
        let emit = Arc::new(FailFrom(std::sync::Mutex::default(), 1));
        let frames = list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            |g| whole_listing(&grant_path(g)),
        )
        .await;
        assert_eq!(frames.len(), 1, "the grant, and no page");
        assert!(!frames
            .iter()
            .any(|f| f.windows(10).any(|w| w == b"listed-161")));
    }
    fn named_chunks(names: &[String], per: usize) -> Vec<maknae_proto::ListChunk> {
        let chunks: Vec<_> = names.chunks(per).collect();
        let last = chunks.len() - 1;
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, part)| maknae_proto::ListChunk {
                entries: part
                    .iter()
                    .map(|n| maknae_proto::ListEntry {
                        name: n.clone(),
                        dir: false,
                    })
                    .collect(),
                last: i == last,
                dropped: 0,
                unlisted: false,
                vanished: 0,
            })
            .collect()
    }
    #[tokio::test]
    async fn a_page_over_the_response_cap_is_refused_and_never_recorded_as_released() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("overcap-161");
        std::fs::create_dir(&dir).unwrap();
        let names = vec!["n".repeat(1000)];
        let emit = Arc::new(Recorder::default());
        let frames = list_on_with(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            AttemptCaps {
                request: maknae_proto::ATTEMPT_REQUEST_MAX,
                response: 600,
            },
            maknae_config::transport_from_section(None).unwrap(),
            |_| named_chunks(&names, 1),
        )
        .await;
        let trail = emit.0.lock().unwrap().clone();
        assert!(
            trail
                .iter()
                .all(|r| !(r.outcome.result == "permit" && r.outcome.reason.contains("released"))),
            "no record says the page was released: {:?}",
            trail.iter().map(|r| &r.outcome.reason).collect::<Vec<_>>()
        );
        assert_eq!(frames.len(), 2, "the grant, then one answer");
        match maknae_proto::decode_response(&frames[1]).unwrap().result {
            RespResult::Err(e) => assert_eq!(e.code, ProtoErrCode::Unauthorized),
            other => panic!("an over-cap page is refused: {other:?}"),
        }
        let last = trail.last().unwrap();
        assert_eq!(last.outcome.result, "deny");
        assert!(
            last.outcome.reason.contains("exceeds the response frame"),
            "{}",
            last.outcome.reason
        );
    }
    struct SlowEntries<P> {
        pdp: P,
        directory: String,
    }
    impl<P: Authorizer> Authorizer for SlowEntries<P> {
        fn decide(&self, request: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(request).verdict
        }
        fn decide_reporting_role(
            &self,
            request: &maknae_security::Request,
        ) -> (maknae_security::Verdict, Option<&'static str>) {
            self.decide_cited(request).into()
        }
        fn decide_cited(&self, request: &maknae_security::Request) -> maknae_security::Decided {
            self.decide_cited_all(std::slice::from_ref(request))
                .pop()
                .unwrap()
        }
        fn decide_cited_all(
            &self,
            requests: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            if requests
                .iter()
                .any(|r| r.resource.0.get("path") != Some(&AttrValue::Str(self.directory.clone())))
            {
                std::thread::sleep(Duration::from_millis(400));
            }
            self.pdp.decide_cited_all(requests)
        }
    }
    struct SlowDirectory<P> {
        pdp: P,
        directory: String,
    }
    impl<P: Authorizer> Authorizer for SlowDirectory<P> {
        fn decide(&self, request: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(request).verdict
        }
        fn decide_reporting_role(
            &self,
            request: &maknae_security::Request,
        ) -> (maknae_security::Verdict, Option<&'static str>) {
            self.decide_cited(request).into()
        }
        fn decide_cited(&self, request: &maknae_security::Request) -> maknae_security::Decided {
            self.decide_cited_all(std::slice::from_ref(request))
                .pop()
                .unwrap()
        }
        fn decide_cited_all(
            &self,
            requests: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            if requests
                .iter()
                .any(|r| r.resource.0.get("path") == Some(&AttrValue::Str(self.directory.clone())))
            {
                std::thread::sleep(Duration::from_millis(400));
            }
            self.pdp.decide_cited_all(requests)
        }
    }
    #[tokio::test]
    async fn a_listing_whose_deadline_passes_before_its_grant_releases_nothing() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("slow-dir-161");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("arrival-161"), b"x").unwrap();
        let emit = Arc::new(Recorder::default());
        let frames = list_on_with(
            &fx,
            SlowDirectory {
                pdp: fixture_pdp(&fx),
                directory: dir.to_str().unwrap().into(),
            },
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            AttemptCaps::default(),
            TransportConfig {
                read_timeout_ms: 300,
                ..maknae_config::transport_from_section(None).unwrap()
            },
            |g| whole_listing(&grant_path(g)),
        )
        .await;
        assert!(
            !frames
                .iter()
                .any(|f| f.windows(11).any(|w| w == b"arrival-161")),
            "the deadline runs from the request's arrival"
        );
        let trail = emit.0.lock().unwrap().clone();
        assert!(trail
            .iter()
            .all(|r| !(r.outcome.result == "permit" && r.outcome.reason.contains("released"))));
    }
    #[tokio::test]
    async fn a_stat_or_read_decided_after_the_arrival_deadline_is_never_answered_or_granted() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = fx.root.join("arrival-161.txt");
        std::fs::write(&file, b"arrival-content-161").unwrap();
        let cfg = TransportConfig {
            read_timeout_ms: 300,
            ..maknae_config::transport_from_section(None).unwrap()
        };
        for (verb, fd) in [
            (stat(&file), maknae_io::open_path_for_stat(&file).unwrap()),
            (
                Verb::Read {
                    path: file.to_str().unwrap().into(),
                    conversation: None,
                    page: None,
                },
                maknae_io::open_path_for_delegation(&file).unwrap(),
            ),
        ] {
            let fds = maknae_io::DelegatedFds::new(1);
            fds.push(fd);
            let emit = Arc::new(Recorder::default());
            let (mut client, mut server) = tokio::io::duplex(1 << 16);
            handle(
                &mut server,
                &verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                Arc::new(SlowDirectory {
                    pdp: fixture_pdp(&fx),
                    directory: file.to_str().unwrap().into(),
                }),
                emit.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &Seq::new(),
                record(),
                Duration::from_secs(10),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await;
            drop(server);
            let frame = maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await;
            assert!(
                frame.map_or(true, |f| matches!(
                    maknae_proto::decode_response(&f).unwrap().result,
                    RespResult::Err(_)
                )),
                "{verb:?}: no answer or grant after the deadline"
            );
            let trail = emit.0.lock().unwrap().clone();
            assert!(
                trail
                    .iter()
                    .all(|r| !(r.outcome.result == "permit"
                        && r.outcome.reason.contains("released"))),
                "{verb:?}: no record says the answer was released: {:?}",
                trail.iter().map(|r| &r.outcome.reason).collect::<Vec<_>>()
            );
            let last = trail.last().cloned().unwrap();
            assert_eq!(
                last.mutation.map(|m| m.status),
                Some(MutationStatus::Incomplete),
                "{verb:?}: {}",
                last.outcome.reason
            );
        }
    }
    struct GatedEntries<P> {
        pdp: P,
        directory: String,
        gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl<P: Authorizer> Authorizer for GatedEntries<P> {
        fn decide(&self, request: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(request).verdict
        }
        fn decide_reporting_role(
            &self,
            request: &maknae_security::Request,
        ) -> (maknae_security::Verdict, Option<&'static str>) {
            self.decide_cited(request).into()
        }
        fn decide_cited(&self, request: &maknae_security::Request) -> maknae_security::Decided {
            self.decide_cited_all(std::slice::from_ref(request))
                .pop()
                .unwrap()
        }
        fn decide_cited_all(
            &self,
            requests: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            if requests
                .iter()
                .any(|r| r.resource.0.get("path") != Some(&AttrValue::Str(self.directory.clone())))
            {
                let (lock, wake) = &*self.gate;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = wake.wait(released).unwrap();
                }
            }
            self.pdp.decide_cited_all(requests)
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listing_decision_that_outlives_its_timeout_holds_its_permit_and_claim_until_it_exits(
    ) {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("outlived-161");
        std::fs::create_dir(&dir).unwrap();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let release = Release(Arc::clone(&gate));
        let free = capacity().available_permits();
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_directory_for_delegation(&dir).unwrap());
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let verb = list_verb(&dir, None);
        let kernel = async {
            handle(
                &mut server,
                &verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                Arc::new(GatedEntries {
                    pdp: fixture_pdp(&fx),
                    directory: dir.to_str().unwrap().into(),
                    gate: Arc::clone(&gate),
                }),
                Arc::new(Recorder::default()),
                Ok(fx.root.clone()),
                &cfg,
                &Seq::new(),
                record(),
                Duration::from_millis(300),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await;
            drop(server);
        };
        let subject = async {
            maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await
            .expect("the grant");
            let chunk = named_chunks(&["held-161".to_string()], 1).remove(0);
            maknae_proto::write_frame(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &maknae_proto::encode_list_chunk(&chunk).unwrap(),
            )
            .await
            .unwrap();
            let _ = maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await;
        };
        bounded(async { tokio::join!(kernel, subject) }).await;
        assert_eq!(
            capacity().available_permits(),
            free - 1,
            "the timed-out worker still holds its capacity permit"
        );
        assert!(
            mutating().try_claim(fx.principal.uid).is_none(),
            "and its requester's claim"
        );
        drop(release);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while capacity().available_permits() < free && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            capacity().available_permits(),
            free,
            "returned once it exits"
        );
        assert!(mutating().try_claim(fx.principal.uid).is_some());
    }
    /// The trail's one intent and its one terminal completion, the completion last.
    fn intent_and_completion(trail: &[AuditRecord]) -> (AuditRecord, AuditRecord) {
        let phased: Vec<&AuditRecord> = trail.iter().filter(|r| r.mutation.is_some()).collect();
        let of = |phase: MutationPhase| {
            phased
                .iter()
                .filter(|r| r.mutation.as_ref().unwrap().phase == phase)
                .map(|r| (*r).clone())
                .collect::<Vec<_>>()
        };
        let (intents, completions) = (of(MutationPhase::Intent), of(MutationPhase::Completion));
        let reasons: Vec<_> = trail.iter().map(|r| &r.outcome.reason).collect();
        assert_eq!(intents.len(), 1, "one intent: {reasons:?}");
        assert_eq!(completions.len(), 1, "one terminal completion: {reasons:?}");
        let (intent, done) = (intents[0].clone(), completions[0].clone());
        assert_eq!(
            phased.last().unwrap().seq,
            done.seq,
            "the completion ends the trail: {reasons:?}"
        );
        assert_eq!(done.mutation.as_ref().unwrap().intent_seq, intent.seq);
        (intent, done)
    }
    async fn stat_to_a_gone_client(fx: &Fixture, file: &Path) -> Vec<AuditRecord> {
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_path_for_stat(file).unwrap());
        let emit = Arc::new(Recorder::default());
        let (client, mut server) = tokio::io::duplex(65536);
        drop(client);
        handle(
            &mut server,
            &stat(file),
            fx.principal.uid,
            Lane::Local,
            &fds,
            Arc::new(fixture_pdp(fx)),
            emit.clone(),
            Ok(fx.root.clone()),
            &cfg,
            &Seq::new(),
            record(),
            Duration::from_secs(10),
            AttemptCaps::default(),
            "US",
            Arc::new(crate::conversation::mem_store::MemStore::default()),
            &Stamp::Client,
            Arc::new(SensitiveList::empty()),
            tokio::time::Instant::now(),
            test_mutations(),
            &mut unstopped(),
        )
        .await;
        let trail = emit.0.lock().unwrap().clone();
        trail
    }
    #[tokio::test]
    async fn every_stat_outcome_ends_in_one_completion_correlated_to_its_intent() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let file = fx.root.join("completed-161");
        std::fs::write(&file, b"x").unwrap();
        let (_, trail) = stat_answer(&fx, &file).await;
        let (intent, done) = intent_and_completion(&trail);
        assert_eq!(intent.outcome.result, "permit");
        assert_eq!(
            (done.outcome.result.as_str(), done.mutation.unwrap().status),
            ("permit", MutationStatus::Applied)
        );
        assert_eq!(done.outcome.reason, "metadata released");

        let trail = stat_to_a_gone_client(&fx, &file).await;
        let (_, done) = intent_and_completion(&trail);
        assert_eq!(done.mutation.unwrap().status, MutationStatus::Incomplete);
        assert_eq!(done.outcome.reason, "metadata: delivery unknown");
    }
    async fn list_to_a_gone_subject(fx: &Fixture, dir: &Path) -> Vec<AuditRecord> {
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_directory_for_delegation(dir).unwrap());
        let emit = Arc::new(Recorder::default());
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let verb = list_verb(dir, None);
        let seq = Seq::new();
        let kernel = async {
            handle(
                &mut server,
                &verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                Arc::new(fixture_pdp(fx)),
                emit.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &seq,
                record(),
                Duration::from_secs(10),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await;
            drop(server);
        };
        let subject = async move {
            maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await
            .unwrap();
            let chunk = named_chunks(&["gone-subject-161".to_string()], 1).remove(0);
            maknae_proto::write_frame(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &maknae_proto::encode_list_chunk(&chunk).unwrap(),
            )
            .await
            .unwrap();
        };
        bounded(async { tokio::join!(kernel, subject) }).await;
        let trail = emit.0.lock().unwrap().clone();
        trail
    }
    #[tokio::test]
    async fn every_listing_outcome_ends_in_one_completion_correlated_to_its_intent() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("completed-dir-161");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("one-161"), b"x").unwrap();
        let emit = Arc::new(Recorder::default());
        list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            |g| whole_listing(&grant_path(g)),
        )
        .await;
        let trail = emit.0.lock().unwrap().clone();
        let (_, done) = intent_and_completion(&trail);
        assert_eq!(done.mutation.unwrap().status, MutationStatus::Applied);
        assert!(
            done.outcome.reason.contains("1 permitted, 1 released"),
            "{}",
            done.outcome.reason
        );

        let emit = Arc::new(Recorder::default());
        list_on_with(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            AttemptCaps {
                request: maknae_proto::ATTEMPT_REQUEST_MAX,
                response: 600,
            },
            maknae_config::transport_from_section(None).unwrap(),
            |_| named_chunks(&["w".repeat(1000)], 1),
        )
        .await;
        let trail = emit.0.lock().unwrap().clone();
        let (_, done) = intent_and_completion(&trail);
        assert_eq!(done.outcome.result, "deny");
        assert!(
            done.outcome.reason.contains("1 permitted, 0 released"),
            "a withheld page released nothing: {}",
            done.outcome.reason
        );

        let trail = list_to_a_gone_subject(&fx, &dir).await;
        let (_, done) = intent_and_completion(&trail);
        assert_eq!(done.mutation.unwrap().status, MutationStatus::Incomplete);
        assert!(
            done.outcome
                .reason
                .contains("1 permitted, 1 in the page, delivery unknown"),
            "{}",
            done.outcome.reason
        );
    }
    #[test]
    fn an_agents_listing_decides_each_entry_under_the_agents_stamp() {
        let fx = Fixture::new();
        let counted = Counting {
            pdp: fixture_pdp(&fx),
            calls: Arc::default(),
        };
        struct Stamped<P> {
            inner: P,
            agents: Arc<std::sync::Mutex<Vec<Option<AttrValue>>>>,
        }
        impl<P: Authorizer> Authorizer for Stamped<P> {
            fn decide(&self, r: &maknae_security::Request) -> maknae_security::Verdict {
                self.decide_cited(r).verdict
            }
            fn decide_reporting_role(
                &self,
                r: &maknae_security::Request,
            ) -> (maknae_security::Verdict, Option<&'static str>) {
                self.decide_cited(r).into()
            }
            fn decide_cited(&self, r: &maknae_security::Request) -> maknae_security::Decided {
                self.decide_cited_all(std::slice::from_ref(r))
                    .pop()
                    .unwrap()
            }
            fn decide_cited_all(
                &self,
                rs: &[maknae_security::Request],
            ) -> Vec<maknae_security::Decided> {
                for r in rs {
                    self.agents
                        .lock()
                        .unwrap()
                        .push(r.subject.0.get(maknae_security::SUBJECT_AGENT).cloned());
                }
                self.inner.decide_cited_all(rs)
            }
        }
        let agents = Arc::default();
        let decider = crate::listing::Decider {
            authorizer: Arc::new(Stamped {
                inner: counted,
                agents: Arc::clone(&agents),
            }),
            verb: list_verb(&fx.root, None),
            uid: fx.principal.uid,
            mutating: mutating().clone(),
            home: fx.root.clone(),
            facts: None,
            personal: None,
            stamped: Some((maknae_config::AgentId::parse("hobi").unwrap(), None)),
        };
        let mut lister = crate::listing::Lister::new(
            fx.root.to_str().unwrap().into(),
            None,
            maknae_proto::ATTEMPT_RESPONSE_MAX,
        );
        lister.take(&named_chunks(&["agent-161".into()], 1)[0], |p| {
            decider.permits(p)
        });
        assert_eq!(
            *agents.lock().unwrap(),
            [Some(AttrValue::Str("hobi".into()))],
            "each entry carries the agent's stamp"
        );
    }
    #[tokio::test]
    async fn a_listing_chunk_while_the_requester_is_busy_ends_incomplete() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("busy-161");
        std::fs::create_dir(&dir).unwrap();
        let held = Arc::new(std::sync::Mutex::new(None));
        let holding = Arc::clone(&held);
        let uid = fx.principal.uid;
        let emit = Arc::new(Recorder::default());
        let frames = list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            move |_| {
                *holding.lock().unwrap() = mutating().try_claim(uid);
                named_chunks(&["busy-entry-161".into()], 1)
            },
        )
        .await;
        assert!(
            held.lock().unwrap().take().is_some(),
            "the test held the claim"
        );
        assert!(!frames
            .iter()
            .any(|f| f.windows(14).any(|w| w == b"busy-entry-161")));
        let (_, done) = intent_and_completion(&emit.0.lock().unwrap());
        assert_eq!(
            done.outcome.reason,
            busy_reason(crate::uid_gate::Busy::Requester)
        );
    }
    #[tokio::test]
    async fn a_continuation_that_cannot_be_written_ends_the_listing_incomplete() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("continued-161");
        std::fs::create_dir(&dir).unwrap();
        let cfg = maknae_config::transport_from_section(None).unwrap();
        let fds = maknae_io::DelegatedFds::new(1);
        fds.push(maknae_io::open_directory_for_delegation(&dir).unwrap());
        let emit = Arc::new(Recorder::default());
        let seq = Seq::new();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let verb = list_verb(&dir, None);
        let kernel = async {
            handle(
                &mut server,
                &verb,
                fx.principal.uid,
                Lane::Local,
                &fds,
                Arc::new(fixture_pdp(&fx)),
                emit.clone(),
                Ok(fx.root.clone()),
                &cfg,
                &seq,
                record(),
                Duration::from_secs(10),
                AttemptCaps::default(),
                "US",
                Arc::new(crate::conversation::mem_store::MemStore::default()),
                &Stamp::Client,
                Arc::new(SensitiveList::empty()),
                tokio::time::Instant::now(),
                test_mutations(),
                &mut unstopped(),
            )
            .await;
            drop(server);
        };
        let subject = async move {
            maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps(),
            )
            .await
            .unwrap();
            let mut chunk = named_chunks(&["first-161".to_string()], 1).remove(0);
            chunk.last = false;
            maknae_proto::write_frame(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &maknae_proto::encode_list_chunk(&chunk).unwrap(),
            )
            .await
            .unwrap();
        };
        bounded(async { tokio::join!(kernel, subject) }).await;
        let (_, done) = intent_and_completion(&emit.0.lock().unwrap());
        assert_eq!(
            done.outcome.reason,
            "listing continuation not delivered; nothing released"
        );
    }
    #[tokio::test]
    async fn a_page_decided_after_its_deadline_is_refused_and_never_recorded_as_released() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("late-161");
        std::fs::create_dir(&dir).unwrap();
        let emit = Arc::new(Recorder::default());
        let names = vec!["late-entry-161".to_string()];
        let frames = list_on_with(
            &fx,
            SlowEntries {
                pdp: fixture_pdp(&fx),
                directory: dir.to_str().unwrap().into(),
            },
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            AttemptCaps::default(),
            TransportConfig {
                read_timeout_ms: 200,
                ..maknae_config::transport_from_section(None).unwrap()
            },
            |_| named_chunks(&names, 1),
        )
        .await;
        assert!(
            !frames
                .iter()
                .any(|f| f.windows(14).any(|w| w == b"late-entry-161")),
            "a late page is never sent"
        );
        let trail = emit.0.lock().unwrap().clone();
        assert!(trail
            .iter()
            .all(|r| !(r.outcome.result == "permit" && r.outcome.reason.contains("released"))));
        assert!(
            trail
                .last()
                .unwrap()
                .outcome
                .reason
                .contains("deadline passed before the answer was recorded"),
            "{:?}",
            trail.last().unwrap().outcome.reason
        );
    }
    #[tokio::test]
    async fn a_page_filled_mid_stream_is_truncated_and_ends_the_exchange() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("midstream-161");
        std::fs::create_dir(&dir).unwrap();
        let names: Vec<String> = (0..1800).map(|i| format!("m{i:05}")).collect();
        let frames = list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            Arc::new(Recorder::default()),
            |_| named_chunks(&names, 600),
        )
        .await;
        assert_eq!(
            frames.len(),
            3,
            "grant, continue, page: the third chunk is never asked for"
        );
        assert_eq!(
            maknae_proto::decode_response(&frames[1]).unwrap().result,
            RespResult::Ok(Payload::ListContinue)
        );
        let page = granted_page(&frames);
        assert!(page.truncated);
        assert_eq!(page.entries.len(), maknae_proto::LIST_RELEASE_MAX);
        assert_eq!(page.entries.last().unwrap().name, names[1023]);
    }
    fn stat161() -> Payload {
        Payload::Stat(maknae_proto::StatView {
            size: 1,
            mtime_secs: 1,
            kind: maknae_proto::StatKind::File,
        })
    }
    fn completion_of(trail: &[AuditRecord]) -> (MutationPhase, MutationStatus, String, String) {
        let last = trail.last().unwrap();
        let meta = last.mutation.as_ref().unwrap();
        (
            meta.phase,
            meta.status,
            last.outcome.result.clone(),
            last.outcome.reason.clone(),
        )
    }
    #[tokio::test(start_paused = true)]
    async fn a_disclosure_over_its_cap_is_refused_and_one_not_delivered_is_unknown() {
        let emit = Recorder::default();
        let mut stream: Vec<u8> = Vec::new();
        let sent = disclose(
            &mut stream,
            &TransportConfig::default(),
            &emit,
            &Seq::new(),
            &test_intent(),
            &stat_account,
            false,
            stat161(),
            8,
            far_deadline(),
            &mut unstopped(),
        )
        .await;
        assert!(!sent);
        assert_eq!(
            completion_of(&emit.0.lock().unwrap()),
            (
                MutationPhase::Completion,
                MutationStatus::Incomplete,
                "deny".to_string(),
                "metadata withheld; answer exceeds the response frame".to_string()
            )
        );
        let frame = maknae_proto::read_frame_of_class(
            &mut stream.as_slice(),
            maknae_proto::FrameClass::Attempt,
            &caps(),
        )
        .await
        .unwrap();
        assert!(matches!(
            maknae_proto::decode_response(&frame).unwrap().result,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::Unauthorized,
                ..
            })
        ));

        let emit = Recorder::default();
        let (client, mut server) = tokio::io::duplex(64);
        drop(client);
        assert!(
            !disclose(
                &mut server,
                &TransportConfig::default(),
                &emit,
                &Seq::new(),
                &test_intent(),
                &stat_account,
                false,
                stat161(),
                maknae_proto::ATTEMPT_RESPONSE_MAX,
                far_deadline(),
                &mut unstopped(),
            )
            .await
        );
        let trail = emit.0.lock().unwrap().clone();
        assert_eq!(trail.len(), 1, "one terminal completion, no second success");
        assert_eq!(
            completion_of(&trail),
            (
                MutationPhase::Completion,
                MutationStatus::Incomplete,
                "permit".to_string(),
                "metadata: delivery unknown".to_string()
            )
        );
    }
    fn far_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(60)
    }
    struct SlowAppend(std::sync::Mutex<Vec<AuditRecord>>);
    impl AuditEmit for SlowAppend {
        fn emit(
            &self,
            record: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            self.0.lock().unwrap().push(record.clone());
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(())
            }
        }
    }
    #[tokio::test(start_paused = true)]
    async fn an_answer_whose_progress_lands_exactly_at_its_deadline_is_not_written() {
        let emit = SlowAppend(std::sync::Mutex::default());
        let mut stream: Vec<u8> = Vec::new();
        let sent = disclose(
            &mut stream,
            &TransportConfig::default(),
            &emit,
            &Seq::new(),
            &test_intent(),
            &stat_account,
            true,
            stat161(),
            maknae_proto::ATTEMPT_RESPONSE_MAX,
            tokio::time::Instant::now() + Duration::from_millis(300),
            &mut unstopped(),
        )
        .await;
        assert!(!sent);
        assert!(stream.is_empty(), "a deadline reached is a deadline passed");
    }
    #[tokio::test(start_paused = true)]
    async fn an_answer_exactly_the_size_of_its_frame_is_sent() {
        let exact = maknae_proto::encode_response(&Response::new(
            PROTOCOL_VERSION,
            RespResult::Ok(stat161()),
            None,
        ))
        .unwrap()
        .len();
        let mut stream: Vec<u8> = Vec::new();
        assert!(
            disclose(
                &mut stream,
                &TransportConfig::default(),
                &Recorder::default(),
                &Seq::new(),
                &test_intent(),
                &stat_account,
                false,
                stat161(),
                exact,
                far_deadline(),
                &mut unstopped(),
            )
            .await
        );
        assert!(!stream.is_empty());
    }
    #[tokio::test(start_paused = true)]
    async fn an_attempt_whose_deadline_is_reached_before_its_grant_grants_nothing() {
        let cfg = TransportConfig::default();
        let emit = Recorder::default();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        attempt(
            &mut server,
            &cfg,
            AttemptCaps::default(),
            &emit,
            test_intent(),
            MutationScope::Exact {
                path: "/attempt-161".into(),
                effect: ReportedEffect::ReadFile,
            },
            maknae_proto::ObjectLabel {
                level: "UNCLASSIFIED".into(),
                categories: Vec::new(),
            },
            None,
            &Seq::new(),
            tokio::time::Instant::now() - Duration::from_millis(cfg.read_timeout_ms),
            &mut unstopped(),
        )
        .await;
        drop(server);
        assert!(
            maknae_proto::read_frame_of_class(
                &mut client,
                maknae_proto::FrameClass::Attempt,
                &caps()
            )
            .await
            .is_err(),
            "no grant once the deadline is reached"
        );
        assert_eq!(
            last_reason(&emit),
            "attempt grant not delivered; no effect authorized"
        );
    }
    #[tokio::test(start_paused = true)]
    async fn an_answer_whose_progress_lands_after_its_deadline_is_not_written() {
        let emit = SlowAppend(std::sync::Mutex::default());
        let mut stream: Vec<u8> = Vec::new();
        disclose(
            &mut stream,
            &TransportConfig::default(),
            &emit,
            &Seq::new(),
            &test_intent(),
            &stat_account,
            true,
            stat161(),
            maknae_proto::ATTEMPT_RESPONSE_MAX,
            tokio::time::Instant::now() + Duration::from_millis(100),
            &mut unstopped(),
        )
        .await;
        assert!(stream.is_empty(), "nothing is written after the deadline");
        let trail = emit.0.lock().unwrap().clone();
        assert_eq!(trail.len(), 2, "progress, then the one completion");
        assert_eq!(
            completion_of(&trail),
            (
                MutationPhase::Completion,
                MutationStatus::Incomplete,
                "permit".to_string(),
                "metadata: delivery unknown".to_string()
            )
        );
    }
    #[tokio::test]
    async fn a_subject_that_cannot_list_is_trailed_as_its_own_refusal() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("unlistable-161");
        std::fs::create_dir(&dir).unwrap();
        let emit = Arc::new(Recorder::default());
        list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            |_| {
                vec![maknae_proto::ListChunk {
                    entries: Vec::new(),
                    last: true,
                    dropped: 0,
                    unlisted: true,
                    vanished: 0,
                }]
            },
        )
        .await;
        let reason = last_reason(&emit);
        assert!(
            reason.starts_with(crate::listing::SUBJECT_UNLISTED),
            "{reason}"
        );
        assert!(!reason.contains("missing or malformed"), "{reason}");
    }
    #[tokio::test]
    async fn an_unsorted_chunk_is_refused_with_its_cause_and_releases_nothing() {
        let _turn = EUID_TURN.lock().await;
        let fx = Fixture::new();
        let dir = fx.root.join("unsorted-161");
        std::fs::create_dir(&dir).unwrap();
        let emit = Arc::new(Recorder::default());
        let entry = |name: &str| maknae_proto::ListEntry {
            name: name.into(),
            dir: false,
        };
        let frames = list_on(
            &fx,
            fixture_pdp(&fx),
            list_verb(&dir, None),
            maknae_io::open_directory_for_delegation(&dir).ok(),
            SensitiveList::empty(),
            emit.clone(),
            |_| {
                vec![
                    maknae_proto::ListChunk {
                        entries: vec![entry("b"), entry("c")],
                        last: false,
                        dropped: 0,
                        unlisted: false,
                        vanished: 0,
                    },
                    maknae_proto::ListChunk {
                        entries: vec![entry("a")],
                        last: true,
                        dropped: 0,
                        unlisted: false,
                        vanished: 0,
                    },
                ]
            },
        )
        .await;
        assert_eq!(frames.len(), 3);
        assert_eq!(
            maknae_proto::decode_response(&frames[1]).unwrap().result,
            RespResult::Ok(Payload::ListContinue)
        );
        assert_eq!(
            maknae_proto::decode_response(&frames[2]).unwrap().result,
            RespResult::Err(ProtoError {
                code: ProtoErrCode::Unauthorized,
                message: crate::listing::ORDER_VIOLATED.into(),
            }),
            "the user is told the cause; the model renders the code"
        );
        let last = emit.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last.outcome.result, "deny");
        assert!(
            last.outcome
                .reason
                .starts_with("listing order violated; listing: 2 received"),
            "{}",
            last.outcome.reason
        );
        assert_eq!(last.mutation.unwrap().status, MutationStatus::Incomplete);
    }
    #[test]
    fn mtime_seconds_keep_the_sign_and_floor() {
        use std::time::UNIX_EPOCH;
        assert_eq!(mtime_secs(UNIX_EPOCH), 0);
        assert_eq!(mtime_secs(UNIX_EPOCH + Duration::new(5, 999_999_999)), 5);
        assert_eq!(mtime_secs(UNIX_EPOCH - Duration::from_secs(5)), -5);
        assert_eq!(
            mtime_secs(UNIX_EPOCH - Duration::from_secs(5) + Duration::from_nanos(7)),
            -5
        );
        assert_eq!(mtime_secs(UNIX_EPOCH - Duration::new(0, 1)), -1);
    }
}
