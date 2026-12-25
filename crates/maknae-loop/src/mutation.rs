//! Cooperative subject-side mutation attempts. A report describes client claims,
//! never a daemon observation or an authorization decision. A blocking syscall may
//! outlive a timeout; its worker can finish that step but cannot start another.
use maknae_config::TransportConfig;
use maknae_io::{
    DirectoryCursor, EffectState, IoError, IoKind, MutationDirectory, MutationFailure,
};
use maknae_proto::{
    self as proto, EffectEntry, MutationGrant, MutationReport, MutationScope, ReportedEffect,
    ReportedFinish, WriteMode,
};
use std::collections::HashSet;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

pub use maknae_agent::wire::WriteCheck;

fn write_base(check: WriteCheck) -> maknae_io::WriteBase {
    match check {
        WriteCheck::Unchecked => maknae_io::WriteBase::Any,
        WriteCheck::Unread => maknae_io::WriteBase::Unread,
        WriteCheck::Read(k) => maknae_io::WriteBase::Version(maknae_io::FileVersion::from_key(k)),
    }
}

pub struct PreparedMutation {
    request: proto::Verb,
    content: Option<proto::Bytes>,
    fd: Option<OwnedFd>,
    error: Option<String>,
    components: Vec<String>,
    check: WriteCheck,
}
impl PreparedMutation {
    pub fn request(&self) -> &proto::Verb {
        &self.request
    }
    pub fn descriptor(&self) -> io::Result<Option<OwnedFd>> {
        self.fd.as_ref().map(OwnedFd::try_clone).transpose()
    }
    pub fn preparation_error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

/// The line the subject sees when its own open failed before arming: the
/// request still goes out, unarmed, and the kernel decides on that.
pub fn arming_diagnostic(p: &PreparedMutation) -> Option<String> {
    p.preparation_error()
        .map(|error| format!("maknae: cannot prepare filesystem operation: {error}"))
}

fn normal(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
        && name.len() <= proto::MAX_MUTATION_PATH_BYTES
}
fn split(path: &str) -> io::Result<(PathBuf, String)> {
    let leaf = path.rsplit('/').next().unwrap_or("");
    if path.len() > proto::MAX_MUTATION_PATH_BYTES || path.contains('\0') || !normal(leaf) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid mutation path",
        ));
    }
    let parent = Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((parent.into(), leaf.into()))
}

/// Opening evidence never creates, truncates, removes or publishes anything.
/// An open failure retains the request so the daemon can audit its refusal.
pub fn prepare_checked(
    mut request: proto::Verb,
    content: Option<proto::Bytes>,
    check: WriteCheck,
) -> Option<PreparedMutation> {
    let mut components = Vec::new();
    let opened = match &mut request {
        proto::Verb::FsWrite { path, mode, .. } => {
            *mode = WriteMode::Existing;
            match split(path) {
                Err(e) => Err(e),
                Ok((parent, leaf)) => {
                    components.push(leaf);
                    match maknae_io::open_path_for_delegation(Path::new(path)) {
                        Ok(fd) => Ok(fd),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            *mode = WriteMode::CreateExclusive;
                            maknae_io::open_directory_for_delegation(&parent)
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        }
        proto::Verb::FsDelete { path, .. } => split(path).and_then(|(parent, leaf)| {
            components.push(leaf);
            maknae_io::open_directory_for_delegation(&parent)
        }),
        proto::Verb::FsMkdir {
            path,
            parents,
            components: wire_components,
            ..
        } => {
            let result = split(path).and_then(|(mut parent, leaf)| {
                components.push(leaf);
                loop {
                    match maknae_io::open_directory_for_delegation(&parent) {
                        Ok(fd) => break Ok(fd),
                        Err(e) if *parents && e.kind() == io::ErrorKind::NotFound => {
                            match maknae_io::open_path_for_stat(&parent) {
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                                Ok(_) => {
                                    break Err(io::Error::new(
                                        io::ErrorKind::AlreadyExists,
                                        "an entry that is not a directory is in the way",
                                    ))
                                }
                                Err(e) => break Err(e),
                            }
                            if components.len() >= usize::from(proto::MAX_MUTATION_DEPTH) {
                                break Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "mkdir depth limit",
                                ));
                            }
                            let Some(text) = parent.to_str() else {
                                break Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "unsupported path name",
                                ));
                            };
                            let (next, name) = split(text)?;
                            components.push(name);
                            parent = next;
                        }
                        Err(e) => break Err(e),
                    }
                }
            });
            components.reverse();
            *wire_components = components.clone();
            result
        }
        proto::Verb::Read { path, .. } => maknae_io::open_path_for_delegation(Path::new(path)),
        proto::Verb::FsStat { path, .. } => maknae_io::open_path_for_stat(Path::new(path)),
        proto::Verb::FsList { path, .. } => {
            maknae_io::open_directory_for_delegation(Path::new(path))
        }
        proto::Verb::SessionNew { cwd, .. } => {
            maknae_io::open_directory_for_delegation(Path::new(cwd))
        }
        _ => return None,
    };
    let (fd, error) = match opened {
        Ok(fd) => (Some(fd), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Some(PreparedMutation {
        request,
        content,
        fd,
        error,
        components,
        check,
    })
}

fn grant_parent(prepared: &PreparedMutation, grant: &MutationGrant) -> Result<PathBuf, String> {
    if prepared.fd.is_none() {
        return Err("namespace grant without prepared directory evidence".into());
    }
    let first = match (&prepared.request, &grant.scope) {
        (
            proto::Verb::FsWrite {
                mode: WriteMode::CreateExclusive,
                ..
            },
            MutationScope::Exact {
                path,
                effect: ReportedEffect::CreatedFile,
            },
        )
        | (
            proto::Verb::FsDelete {
                recursive: false, ..
            },
            MutationScope::Exact {
                path,
                effect: ReportedEffect::DeletedEntry,
            },
        )
        | (
            proto::Verb::FsMkdir { parents: false, .. },
            MutationScope::Exact {
                path,
                effect: ReportedEffect::CreatedDirectory,
            },
        ) => path,
        (
            proto::Verb::FsDelete {
                recursive: true, ..
            },
            MutationScope::RecursiveDelete { root },
        ) => root,
        (proto::Verb::FsMkdir { parents: true, .. }, MutationScope::Directories { paths })
            if !paths.is_empty() && paths.len() == prepared.components.len() =>
        {
            &paths[0]
        }
        _ => return Err("mutation grant does not match prepared operation".into()),
    };
    let (parent, leaf) = split(first).map_err(|e| e.to_string())?;
    if !Path::new(first).is_absolute() || prepared.components.first() != Some(&leaf) {
        return Err("mutation grant does not match prepared leaf".into());
    }
    // Reject noncanonical lexical spelling, while allowing a requested parent alias:
    // the held descriptor below is compared with the daemon's canonical parent.
    let mut current = parent.clone();
    for (index, component) in prepared.components.iter().enumerate() {
        if !normal(component) {
            return Err("invalid prepared component".into());
        }
        current.push(component);
        let expected = match &grant.scope {
            MutationScope::Directories { paths } => &paths[index],
            _ => first,
        };
        if current.to_str() != Some(expected)
            || current.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err("mutation grant component mismatch".into());
        }
    }
    Ok(parent)
}

fn grant_object(prepared: &PreparedMutation, grant: &MutationGrant) -> Result<PathBuf, String> {
    if prepared.fd.is_none() {
        return Err("object grant without prepared object evidence".into());
    }
    let expected = match prepared.request {
        proto::Verb::Read { .. } => ReportedEffect::ReadFile,
        _ => ReportedEffect::ReplacedFile,
    };
    match &grant.scope {
        MutationScope::Exact { path, effect }
            if *effect == expected && Path::new(path).is_absolute() =>
        {
            Ok(PathBuf::from(path))
        }
        _ => Err("mutation grant does not match prepared operation".into()),
    }
}
enum Granted {
    Object(PathBuf),
    Parent(PathBuf),
}

struct WalkFrame {
    directory: MutationDirectory,
    cursor: DirectoryCursor,
    leaf: String,
    depth: usize,
}
const CLIENT_PAGE_MAX: u64 = 1 << 20;

pub struct ReadResult {
    pub content: maknae_io::Zeroizing<Vec<u8>>,
    pub label: proto::ObjectLabel,
    pub page: PageMeta,
}

impl std::fmt::Debug for ReadResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadResult")
            .field("content", &format_args!("<{} bytes>", self.content.len()))
            .field("label", &self.label)
            .field("page", &self.page)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageMeta {
    pub start: u64,
    pub lines: Option<(u64, u64)>,
    pub complete_last: bool,
    pub next: Option<(u64, u64)>,
    pub eof: bool,
    pub version: maknae_io::FileVersion,
}

pub async fn stream_pages<F, Fut, W>(mut fetch: F, out: &mut W) -> Result<bool, String>
where
    F: FnMut(proto::PageRequest) -> Fut,
    Fut: std::future::Future<Output = Result<Option<ReadResult>, String>>,
    W: std::io::Write,
{
    let mut at = (1u64, 0u64);
    let mut version: Option<maknae_io::FileVersion> = None;
    loop {
        let request = proto::PageRequest {
            offset_line: at.0,
            limit_lines: u32::MAX,
            column: at.1,
        };
        let Some(read) = fetch(request).await? else {
            return Ok(false);
        };
        if *version.get_or_insert(read.page.version) != read.page.version {
            return Err("file changed during the read; stopped".into());
        }
        out.write_all(&read.content)
            .map_err(|e| format!("writing content to stdout: {e}"))?;
        match read.page.next {
            None => return Ok(true),
            Some(next) if next <= at => return Err("read did not advance; stopped".into()),
            Some(next) => at = next,
        }
    }
}

enum Work {
    Read {
        held: OwnedFd,
        path: PathBuf,
        page: proto::PageRequest,
    },
    Replace {
        held: OwnedFd,
        path: PathBuf,
        bytes: proto::Bytes,
        check: WriteCheck,
    },
    Create {
        parent: MutationDirectory,
        leaf: String,
        bytes: proto::Bytes,
    },
    Delete {
        parent: MutationDirectory,
        leaf: String,
        recursive: bool,
        stack: Vec<WalkFrame>,
        pending: Option<String>,
        read_first: bool,
    },
    Mkdir {
        parent: MutationDirectory,
        components: std::collections::VecDeque<String>,
        parents: bool,
    },
    /// Refused before any effect: the held directory is not the granted parent.
    Withheld {
        path: PathBuf,
    },
    Done,
}
struct Worker {
    work: Work,
    grant: MutationGrant,
    deadline: Instant,
    frame_cap: usize,
    next_index: u32,
    seen: HashSet<String>,
    content: Option<maknae_io::Zeroizing<Vec<u8>>>,
    page: Option<PageMeta>,
    stale: bool,
    withheld: bool,
    attempted: bool,
    diverted: bool,
    version: Option<maknae_io::FileVersion>,
}
struct Step {
    effect: Option<EffectEntry>,
    finish: Option<(ReportedFinish, Option<String>)>,
}
impl Step {
    fn stop(outcome: ReportedFinish, path: Option<String>) -> Self {
        Self {
            effect: None,
            finish: Some((outcome, path)),
        }
    }
}
fn io_finish(error: &IoError) -> ReportedFinish {
    match error {
        IoError::NonUtf8Component { .. } => ReportedFinish::UnsupportedName,
        IoError::MutationPathChanged { .. } => ReportedFinish::PathChanged,
        IoError::StaleBase { .. } => ReportedFinish::PathChanged,
        IoError::DeadlineElapsed { .. } => ReportedFinish::LimitReached,
        IoError::TargetTooLarge { .. } => ReportedFinish::LimitReached,
        IoError::SizeChanged { .. } => ReportedFinish::PathChanged,
        _ => ReportedFinish::OsRefused,
    }
}
/// `(stale, withheld)` for a replace that failed (ADR-0034 decision 7). A stale base
/// is `stale` only when the subject can read the file. Any other failure decided
/// before a write syscall is `withheld`; one that may have reached the file is neither.
fn refused_replace(e: &MutationFailure, readable: impl FnOnce() -> bool) -> (bool, bool) {
    match &e.source {
        IoError::StaleBase { .. } if readable() => (true, false),
        _ => (false, e.before_write),
    }
}
fn error_step(e: MutationFailure, effect: ReportedEffect, path: String) -> Step {
    let changed = e.state != EffectState::NoEffect;
    let outcome = match e.state {
        EffectState::DurabilityUnknown => ReportedFinish::DurabilityUnknown,
        EffectState::Partial | EffectState::Applied => ReportedFinish::Partial,
        EffectState::NoEffect => io_finish(&e.source),
    };
    Step {
        effect: changed.then(|| EffectEntry {
            path: path.clone(),
            effect,
            length: None,
            range: None,
            lines: None,
        }),
        finish: Some((outcome, Some(path))),
    }
}
fn batch(id: proto::MutationId, index: u32, entry: EffectEntry) -> MutationReport {
    MutationReport::Batch {
        id,
        first_index: index,
        effects: vec![entry],
    }
}
fn finished(
    id: proto::MutationId,
    index: u32,
    outcome: ReportedFinish,
    stopped_at: Option<String>,
) -> MutationReport {
    MutationReport::Finished {
        id,
        next_index: index,
        outcome,
        stopped_at,
    }
}
fn fits(report: &MutationReport, cap: usize) -> bool {
    proto::encode_mutation_report(report).is_ok_and(|bytes| bytes.len() <= cap)
}
impl Worker {
    /// Reserve both effect and every terminal form before entering the syscall.
    /// A stop here precedes the effect it reserves for, so it is certified pre-effect
    /// when no earlier effect syscall was attempted.
    fn reserve(
        &mut self,
        path: &Path,
        effect: ReportedEffect,
        depth: usize,
    ) -> Result<String, Box<Step>> {
        let reserved = self.reservation(path, effect, depth);
        if reserved.is_err() {
            self.withheld = !self.attempted;
        }
        reserved
    }
    /// An effect syscall was reached unless the failure is certified before it.
    fn reached<T>(&mut self, result: &Result<T, MutationFailure>) {
        self.attempted |= result.as_ref().map_or_else(|e| !e.before_write, |_| true);
    }
    fn reservation(
        &self,
        path: &Path,
        effect: ReportedEffect,
        depth: usize,
    ) -> Result<String, Box<Step>> {
        let Some(path) = path.to_str() else {
            return Err(Box::new(Step::stop(ReportedFinish::UnsupportedName, None)));
        };
        if path.len() > proto::MAX_MUTATION_PATH_BYTES
            || depth > usize::from(self.grant.limits.max_depth)
            || self.next_index >= self.grant.limits.max_effects
            || Instant::now() >= self.deadline
        {
            return Err(Box::new(Step::stop(ReportedFinish::LimitReached, None)));
        }
        if self.seen.contains(path) {
            return Err(Box::new(Step::stop(
                ReportedFinish::PathChanged,
                Some(path.into()),
            )));
        }
        let entry = EffectEntry {
            path: path.into(),
            effect,
            length: (effect == ReportedEffect::ReadFile).then_some(u64::MAX),
            range: (effect == ReportedEffect::ReadFile).then_some(proto::ByteRange {
                start: u64::MAX,
                end: u64::MAX,
            }),
            lines: (effect == ReportedEffect::ReadFile).then_some(proto::LineSpan {
                first: u64::MAX,
                last: u64::MAX,
                complete_last: false,
            }),
        };
        if !fits(
            &batch(self.grant.id, self.next_index, entry),
            self.frame_cap,
        ) {
            return Err(Box::new(Step::stop(ReportedFinish::LimitReached, None)));
        }
        for outcome in [
            ReportedFinish::Success,
            ReportedFinish::OsRefused,
            ReportedFinish::Partial,
            ReportedFinish::LimitReached,
            ReportedFinish::PathChanged,
            ReportedFinish::UnsupportedName,
            ReportedFinish::DurabilityUnknown,
        ] {
            for index in [self.next_index, self.next_index + 1] {
                if !fits(
                    &finished(self.grant.id, index, outcome, Some(path.into())),
                    self.frame_cap,
                ) {
                    return Err(Box::new(Step::stop(ReportedFinish::LimitReached, None)));
                }
            }
        }
        Ok(path.into())
    }
    fn step(&mut self) -> Step {
        let work = std::mem::replace(&mut self.work, Work::Done);
        match work {
            Work::Done => Step::stop(ReportedFinish::Success, None),
            Work::Withheld { path } => {
                self.withheld = true;
                self.diverted = true;
                Step::stop(
                    ReportedFinish::PathChanged,
                    path.to_str().map(str::to_string),
                )
            }
            Work::Read { held, path, page } => {
                let path = match self.reserve(&path, ReportedEffect::ReadFile, 1) {
                    Ok(p) => p,
                    Err(s) => return *s,
                };
                let window = maknae_io::PageWindow {
                    offset_line: page.offset_line,
                    limit_lines: page.limit_lines,
                    column: page.column,
                };
                let cap = self.grant.limits.max_bytes.min(CLIENT_PAGE_MAX);
                match maknae_io::read_held_page(
                    held.as_fd(),
                    Path::new(&path),
                    window,
                    cap,
                    self.deadline,
                ) {
                    Ok(pg) => {
                        let len = pg.content.len() as u64;
                        let effect = EffectEntry {
                            path,
                            effect: ReportedEffect::ReadFile,
                            length: Some(len),
                            range: Some(proto::ByteRange {
                                start: pg.start,
                                end: pg.start + len,
                            }),
                            lines: pg.lines.map(|(first, last)| proto::LineSpan {
                                first,
                                last,
                                complete_last: pg.complete_last,
                            }),
                        };
                        self.page = Some(PageMeta {
                            start: pg.start,
                            lines: pg.lines,
                            complete_last: pg.complete_last,
                            next: pg.next.map(|n| (n.line, n.column)),
                            eof: pg.eof,
                            version: pg.version,
                        });
                        self.content = Some(pg.content);
                        Step {
                            effect: Some(effect),
                            finish: Some((ReportedFinish::Success, None)),
                        }
                    }
                    Err(e) => error_step(e, ReportedEffect::ReadFile, path),
                }
            }
            Work::Replace {
                held,
                path,
                bytes,
                check,
            } => {
                let path = match self.reserve(&path, ReportedEffect::ReplacedFile, 1) {
                    Ok(p) => p,
                    Err(s) => return *s,
                };
                match maknae_io::replace_held_file(
                    held.as_fd(),
                    Path::new(&path),
                    &bytes.0,
                    write_base(check),
                ) {
                    Ok(version) => {
                        self.version = version;
                        Step {
                            effect: Some(EffectEntry {
                                path,
                                effect: ReportedEffect::ReplacedFile,
                                length: None,
                                range: None,
                                lines: None,
                            }),
                            finish: Some((ReportedFinish::Success, None)),
                        }
                    }
                    Err(e) => {
                        self.attempted = !e.before_write;
                        (self.stale, self.withheld) = refused_replace(&e, || {
                            maknae_io::held_file_is_readable(held.as_fd(), Path::new(&path))
                        });
                        error_step(e, ReportedEffect::ReplacedFile, path)
                    }
                }
            }
            Work::Create {
                parent,
                leaf,
                bytes,
            } => {
                let path = match self.reserve(
                    &parent.path().join(&leaf),
                    ReportedEffect::CreatedFile,
                    1,
                ) {
                    Ok(p) => p,
                    Err(s) => return *s,
                };
                match parent.create_exclusive(&leaf, &bytes.0) {
                    Ok(created) => {
                        self.version = created.version;
                        Step {
                            effect: Some(EffectEntry {
                                path,
                                effect: ReportedEffect::CreatedFile,
                                length: None,
                                range: None,
                                lines: None,
                            }),
                            finish: Some((ReportedFinish::Success, None)),
                        }
                    }
                    Err(e) => {
                        self.attempted = !e.before_write;
                        self.withheld = e.before_write;
                        error_step(e, ReportedEffect::CreatedFile, path)
                    }
                }
            }
            Work::Mkdir {
                mut parent,
                mut components,
                parents,
            } => loop {
                let Some(leaf) = components.pop_front() else {
                    return Step::stop(ReportedFinish::Success, None);
                };
                let depth = match &self.grant.scope {
                    MutationScope::Directories { paths } => paths.len() - components.len(),
                    _ => 1,
                };
                let path = match self.reserve(
                    &parent.path().join(&leaf),
                    ReportedEffect::CreatedDirectory,
                    depth,
                ) {
                    Ok(p) => p,
                    Err(s) => return *s,
                };
                let made = parent.mkdir_one(&leaf);
                self.reached(&made);
                match made {
                    Ok(_) => {
                        let effect = Some(EffectEntry {
                            path: path.clone(),
                            effect: ReportedEffect::CreatedDirectory,
                            length: None,
                            range: None,
                            lines: None,
                        });
                        if components.is_empty() {
                            return Step {
                                effect,
                                finish: Some((ReportedFinish::Success, None)),
                            };
                        }
                        match parent.open_child_directory(&leaf) {
                            Ok(child) => {
                                self.work = Work::Mkdir {
                                    parent: child,
                                    components,
                                    parents,
                                };
                                return Step {
                                    effect,
                                    finish: None,
                                };
                            }
                            Err(e) => {
                                return Step {
                                    effect,
                                    finish: Some((io_finish(&e), Some(path))),
                                }
                            }
                        }
                    }
                    Err(MutationFailure {
                        state: EffectState::NoEffect,
                        source:
                            IoError::Io {
                                kind: IoKind::AlreadyExists,
                                ..
                            },
                        ..
                    }) if parents => match parent.open_child_directory(&leaf) {
                        Ok(child) => parent = child,
                        Err(e) => return Step::stop(io_finish(&e), Some(path)),
                    },
                    Err(e) => {
                        self.withheld = !self.attempted;
                        return error_step(e, ReportedEffect::CreatedDirectory, path);
                    }
                }
            },
            Work::Delete {
                parent,
                leaf,
                recursive,
                mut stack,
                mut pending,
                read_first,
            } => {
                if read_first {
                    let depth = recursive.then_some(usize::from(self.grant.limits.max_depth));
                    if let Err(e) = parent.check_readable(&leaf, depth) {
                        self.withheld = !self.attempted;
                        return Step::stop(io_finish(&e.source), None);
                    }
                }
                loop {
                    if Instant::now() >= self.deadline {
                        return Step::stop(ReportedFinish::LimitReached, None);
                    }
                    // Try removal first: empty directories need no read/search access
                    // on the directory itself, including modes 0300 and 0000.
                    let (target_parent, target_leaf, depth, closing) = if stack.is_empty() {
                        (&parent, leaf.clone(), 0, false)
                    } else if let Some(name) = pending.take() {
                        (&stack.last().unwrap().directory, name, stack.len(), false)
                    } else {
                        let last = stack.last_mut().unwrap();
                        match last.cursor.next_entry() {
                            Ok(Some(entry)) => {
                                pending = match entry.name.into_string() {
                                    Ok(name) => Some(name),
                                    Err(_) => {
                                        return Step::stop(ReportedFinish::UnsupportedName, None)
                                    }
                                };
                                continue;
                            }
                            Ok(None) => {
                                let name = last.leaf.clone();
                                let closing_depth = last.depth;
                                let dir = if stack.len() == 1 {
                                    &parent
                                } else {
                                    &stack[stack.len() - 2].directory
                                };
                                (dir, name, closing_depth, true)
                            }
                            Err(e) => return Step::stop(io_finish(&e), None),
                        }
                    };
                    let path = match self.reserve(
                        &target_parent.path().join(&target_leaf),
                        ReportedEffect::DeletedEntry,
                        depth,
                    ) {
                        Ok(p) => p,
                        Err(s) => return *s,
                    };
                    let removed = target_parent.remove_entry(&target_leaf);
                    self.reached(&removed);
                    match removed {
                        Ok(_) => {
                            if closing {
                                stack.pop();
                            }
                            let done = stack.is_empty();
                            if !done {
                                self.work = Work::Delete {
                                    parent,
                                    leaf,
                                    recursive,
                                    stack,
                                    pending,
                                    read_first: false,
                                };
                            }
                            return Step {
                                effect: Some(EffectEntry {
                                    path,
                                    effect: ReportedEffect::DeletedEntry,
                                    length: None,
                                    range: None,
                                    lines: None,
                                }),
                                finish: done.then_some((ReportedFinish::Success, None)),
                            };
                        }
                        Err(MutationFailure {
                            state: EffectState::NoEffect,
                            source:
                                IoError::Io {
                                    kind: IoKind::DirectoryNotEmpty,
                                    ..
                                },
                            ..
                        }) if recursive && !closing => {
                            if depth >= usize::from(self.grant.limits.max_depth) {
                                return Step::stop(ReportedFinish::LimitReached, Some(path));
                            }
                            let child = match target_parent.open_child_directory(&target_leaf) {
                                Ok(c) => c,
                                Err(e) => return Step::stop(io_finish(&e), Some(path)),
                            };
                            let cursor = match child.cursor() {
                                Ok(c) => c,
                                Err(e) => return Step::stop(io_finish(&e), Some(path)),
                            };
                            stack.push(WalkFrame {
                                directory: child,
                                cursor,
                                leaf: target_leaf,
                                depth,
                            });
                        }
                        Err(e) => {
                            self.withheld = !self.attempted;
                            return error_step(e, ReportedEffect::DeletedEntry, path);
                        }
                    }
                }
            }
        }
    }
}

async fn report<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cap: usize,
    deadline: Instant,
    message: MutationReport,
    id: proto::MutationId,
    index: u32,
) -> Result<(), String> {
    let body = proto::encode_mutation_report(&message).map_err(|e| e.to_string())?;
    if body.len() > cap {
        return Err("mutation report exceeds frame limit; no automatic retry".into());
    }
    let exchange = async {
        proto::write_frame(stream, proto::FrameClass::Attempt, &body)
            .await
            .map_err(|e| e.to_string())?;
        let bytes = proto::read_frame_of_class(
            stream,
            proto::FrameClass::Attempt,
            &proto::FrameCaps {
                control: 0,
                attempt: proto::ATTEMPT_RESPONSE_MAX,
                prompt: 0,
                launch_input: 0,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        let ack = proto::decode_mutation_ack(&bytes).map_err(|e| e.to_string())?;
        if ack.id != id || ack.next_index != index {
            return Err("mutation acknowledgment correlation mismatch".into());
        }
        Ok(())
    };
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), exchange).await.map_err(|_| "mutation acknowledgment timed out; effects may already have occurred; no automatic retry".to_string())?
}

pub async fn execute<S: AsyncRead + AsyncWrite + Unpin + Send>(
    prepared: PreparedMutation,
    grant: MutationGrant,
    stream: &mut S,
    cfg: &TransportConfig,
    written: crate::send::WriteCompleted,
    diag: &mut (dyn FnMut(String) + Send),
) -> Result<WriteEnd, String> {
    run_attempt(
        prepared,
        grant,
        stream,
        cfg,
        proto::ATTEMPT_REQUEST_MAX,
        written.at(),
        diag,
    )
    .await
    .map(|a| WriteEnd {
        applied: a.success,
        stale: a.stale,
        withheld: a.withheld,
        version: a.version.map(|v| v.key()),
    })
}
pub async fn execute_read<S: AsyncRead + AsyncWrite + Unpin + Send>(
    prepared: PreparedMutation,
    grant: MutationGrant,
    stream: &mut S,
    cfg: &TransportConfig,
    written: crate::send::WriteCompleted,
    diag: &mut (dyn FnMut(String) + Send),
) -> Result<Option<ReadResult>, String> {
    let label = grant.label.clone();
    run_attempt(
        prepared,
        grant,
        stream,
        cfg,
        proto::ATTEMPT_REQUEST_MAX,
        written.at(),
        diag,
    )
    .await
    .map(|a| match (a.success, a.content, a.page) {
        (true, Some(content), Some(page)) => Some(ReadResult {
            content,
            label,
            page,
        }),
        _ => None,
    })
}
const LIST_ENTRY_OVERHEAD: usize = 16;
const LIST_CHUNK_OVERHEAD: usize = 64;

/// The subject's names, in order, as chunks that each encode within `cap`.
fn list_chunks(
    entries: Vec<maknae_io::ListedEntry>,
    dropped: u32,
    vanished: u32,
    cap: usize,
) -> Vec<proto::ListChunk> {
    let budget = cap.saturating_sub(LIST_CHUNK_OVERHEAD);
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut used = 0;
    for entry in entries {
        let size = entry.name.len() + LIST_ENTRY_OVERHEAD;
        if !current.is_empty() && used + size > budget {
            chunks.push(std::mem::take(&mut current));
            used = 0;
        }
        used += size;
        current.push(proto::ListEntry {
            name: entry.name,
            dir: entry.dir,
        });
    }
    chunks.push(current);
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, entries)| proto::ListChunk {
            entries,
            last: i == last,
            dropped: if i == last { dropped } else { 0 },
            unlisted: false,
            vanished: if i == last { vanished } else { 0 },
        })
        .collect()
}

/// The page's entries are names this subject reported, after the cursor, in order.
fn page_is_reported(
    page: &proto::ListGrant,
    sent: &[proto::ListEntry],
    after: Option<&str>,
) -> bool {
    page.entries.len() <= proto::LIST_RELEASE_MAX
        && page.entries.windows(2).all(|w| w[0].name < w[1].name)
        && page.entries.iter().all(|e| {
            after.is_none_or(|a| e.name.as_str() > a)
                && sent
                    .binary_search_by(|s| s.name.cmp(&e.name))
                    .is_ok_and(|i| sent[i].dir == e.dir)
        })
}

/// What the kernel decided and withheld, as far as this subject can count it: the names it
/// sent after the cursor, up to the last released when the page is truncated.
fn withheld_count(
    page: &proto::ListGrant,
    sent: &[proto::ListEntry],
    after: Option<&str>,
) -> usize {
    let through = page
        .truncated
        .then(|| page.entries.last().map(|e| e.name.as_str()))
        .flatten();
    sent.iter()
        .filter(|s| after.is_none_or(|a| s.name.as_str() > a))
        .filter(|s| through.is_none_or(|t| s.name.as_str() <= t))
        .count()
        .saturating_sub(page.entries.len())
}

fn entries(n: u32) -> String {
    format!("{n} entr{}", if n == 1 { "y" } else { "ies" })
}

/// The user's lines for names this subject could not send.
fn unlisted_lines(dropped: u32, vanished: u32) -> Vec<String> {
    let mut lines = Vec::new();
    if dropped > 0 {
        lines.push(format!(
            "maknae: {} with a non-UTF-8 name not listed",
            entries(dropped)
        ));
    }
    if vanished > 0 {
        lines.push(format!(
            "maknae: {} changed while being listed and not listed",
            entries(vanished)
        ));
    }
    lines
}

/// Tells the kernel this subject could not list the directory, so its trail says so; the
/// kernel's answer changes nothing here.
async fn unlisted<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) {
    let chunk = proto::ListChunk {
        entries: Vec::new(),
        last: true,
        dropped: 0,
        unlisted: true,
        vanished: 0,
    };
    let Ok(body) = proto::encode_list_chunk(&chunk) else {
        return;
    };
    let _ = tokio::time::timeout_at(deadline, async {
        proto::write_frame(stream, proto::FrameClass::Attempt, &body).await?;
        proto::read_frame_of_class(
            stream,
            proto::FrameClass::Attempt,
            &proto::FrameCaps {
                control: 0,
                attempt: proto::ATTEMPT_RESPONSE_MAX,
                prompt: 0,
                launch_input: 0,
            },
        )
        .await
        .map(drop)
    })
    .await;
}

/// An `fs.list` after its grant: enumerate the delegated directory, send it in chunks,
/// and release the page only once the kernel answers it, which it does after recording it.
/// `Ok(Err(_))` is the kernel's refusal; `Err` is this side's own failure.
pub async fn execute_list<S: AsyncRead + AsyncWrite + Unpin + Send>(
    prepared: PreparedMutation,
    grant: MutationGrant,
    stream: &mut S,
    cfg: &TransportConfig,
    written: crate::send::WriteCompleted,
    diag: &mut (dyn FnMut(String) + Send),
) -> Result<Result<proto::ListGrant, proto::ProtoError>, String> {
    let (proto::Verb::FsList { after, .. }, Some(held)) = (&prepared.request, &prepared.fd) else {
        return Err("listing grant without prepared directory evidence".into());
    };
    let granted = match &grant.scope {
        MutationScope::Exact {
            path,
            effect: ReportedEffect::ReadFile,
        } if Path::new(path).is_absolute() => PathBuf::from(path),
        _ => return Err("listing grant does not match prepared operation".into()),
    };
    if grant.limits.deadline_ms == 0 {
        return Err("invalid listing grant limits".into());
    }
    let deadline = written
        .at()
        .checked_add(Duration::from_millis(
            grant.limits.deadline_ms.min(cfg.read_timeout_ms),
        ))
        .ok_or_else(|| "listing deadline exceeds monotonic clock range".to_string())?;
    let deadline = tokio::time::Instant::from_std(deadline);
    let held = held.try_clone().map_err(|e| e.to_string())?;
    let listing = match tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || {
            maknae_io::list_delegated_directory(held.as_fd(), &granted, proto::LIST_RECEIVE_MAX)
        }),
    )
    .await
    {
        Ok(Ok(Ok(listing))) => listing,
        failed => {
            let why = match failed {
                Ok(Ok(Err(e))) => e.to_string(),
                Ok(Err(e)) => e.to_string(),
                _ => "enumeration timed out".to_string(),
            };
            unlisted(stream, deadline).await;
            return Err(format!("list not performed: {why}"));
        }
    };
    let (dropped, vanished) = (listing.dropped, listing.vanished);
    let chunks = list_chunks(
        listing.entries,
        dropped,
        vanished,
        proto::ATTEMPT_REQUEST_MAX,
    );
    let sent: Vec<proto::ListEntry> = chunks.iter().flat_map(|c| c.entries.clone()).collect();
    let after = after.as_deref();
    let exchange = async {
        for chunk in &chunks {
            let body = proto::encode_list_chunk(chunk).map_err(|e| e.to_string())?;
            if body.len() > proto::ATTEMPT_REQUEST_MAX {
                return Err("listing chunk exceeds frame limit".to_string());
            }
            proto::write_frame(stream, proto::FrameClass::Attempt, &body)
                .await
                .map_err(|e| e.to_string())?;
            let bytes = proto::read_frame_of_class(
                stream,
                proto::FrameClass::Attempt,
                &proto::FrameCaps {
                    control: 0,
                    attempt: proto::ATTEMPT_RESPONSE_MAX,
                    prompt: 0,
                    launch_input: 0,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
            match proto::decode_response(&bytes)
                .map_err(|e| e.to_string())?
                .result
            {
                proto::RespResult::Ok(proto::Payload::ListContinue) => {}
                proto::RespResult::Ok(proto::Payload::ListGrant(page)) => {
                    return if page_is_reported(&page, &sent, after) {
                        Ok(Ok(page))
                    } else {
                        Err("protocol error: listing page names an entry the subject did not report".into())
                    };
                }
                proto::RespResult::Err(refused) => return Ok(Err(refused)),
                other => {
                    return Err(format!(
                        "protocol error: unexpected listing reply: {other:?}"
                    ))
                }
            }
        }
        Err("protocol error: listing ended without a page".to_string())
    };
    let answer = tokio::time::timeout_at(deadline, exchange)
        .await
        .map_err(|_| "list not performed: the listing exchange timed out".to_string())??;
    for line in unlisted_lines(dropped, vanished) {
        diag(line);
    }
    if let Ok(page) = &answer {
        let withheld = withheld_count(page, &sent, after);
        if withheld > 0 {
            diag(format!(
                "maknae: {withheld} entr{} not released",
                if withheld == 1 { "y" } else { "ies" }
            ));
        }
    }
    Ok(answer)
}

/// The stderr line for an attempt that did not succeed. A stale refusal gets
/// none: the model is told, and it is not a failure of the agent's user (#388).
fn stop_line(
    outcome: ReportedFinish,
    reading: bool,
    writing: bool,
    stale: bool,
    withheld: bool,
    effects: u32,
) -> Option<String> {
    match outcome {
        ReportedFinish::Success => None,
        _ if reading => Some(format!("read not performed: {outcome:?}")),
        _ if stale => None,
        _ if withheld && writing => Some(format!(
            "write not performed: {outcome:?}; nothing was written"
        )),
        _ if withheld => Some(format!(
            "mutation not performed: {outcome:?}; nothing was changed"
        )),
        _ => Some(format!(
            "mutation stopped: {outcome:?}; {effects} effect(s) reported"
        )),
    }
}

struct Attempted {
    success: bool,
    content: Option<maknae_io::Zeroizing<Vec<u8>>>,
    page: Option<PageMeta>,
    stale: bool,
    withheld: bool,
    version: Option<maknae_io::FileVersion>,
}

/// A write attempt's end: `stale` is true only when the #388 check refused it,
/// before any write syscall, and the file is readable; `withheld` only when the client
/// certified that no effect syscall was attempted (ADR-0034 decision 7). `version` is
/// the written file's, when known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteEnd {
    pub applied: bool,
    pub stale: bool,
    pub withheld: bool,
    pub version: Option<[i64; 7]>,
}
/// Everything an attempt does before its first effect; an `Err` is certain to have had none.
async fn start_attempt(
    prepared: PreparedMutation,
    grant: MutationGrant,
    cfg: &TransportConfig,
    cap: usize,
    written_at: Instant,
) -> Result<(Worker, proto::MutationId, Instant), String> {
    let granted = match &prepared.request {
        proto::Verb::FsWrite {
            mode: WriteMode::Existing,
            ..
        }
        | proto::Verb::Read { .. } => Granted::Object(grant_object(&prepared, &grant)?),
        _ => Granted::Parent(grant_parent(&prepared, &grant)?),
    };
    if grant.limits.max_effects == 0
        || grant.limits.max_effects > proto::MAX_MUTATION_EFFECTS
        || grant.limits.max_depth == 0
        || grant.limits.max_depth > proto::MAX_MUTATION_DEPTH
        || grant.limits.deadline_ms == 0
    {
        return Err("invalid mutation grant limits".into());
    }
    // Charge grant delivery to the attempt window from the request's write completion.
    // Acknowledgments never refresh this deadline.
    let deadline = written_at
        .checked_add(Duration::from_millis(
            grant.limits.deadline_ms.min(cfg.read_timeout_ms),
        ))
        .ok_or_else(|| "mutation deadline exceeds monotonic clock range".to_string())?;
    if Instant::now() >= deadline {
        return Err(
            "mutation attempt expired before grant receipt; no namespace effect started".into(),
        );
    }
    let id = grant.id;
    if !fits(&finished(id, 0, ReportedFinish::LimitReached, None), cap) {
        return Err("frame limit cannot hold mutation completion; no effect attempted".into());
    }
    let initialize = tokio::task::spawn_blocking(move || -> Result<Worker, String> {
        let evidence = prepared
            .fd
            .ok_or("mutation grant without prepared evidence")?;
        let work = match granted {
            Granted::Object(path) => match prepared.request {
                proto::Verb::Read { page, .. } => Work::Read {
                    held: evidence,
                    path,
                    page: page.unwrap_or(proto::WHOLE_FILE),
                },
                proto::Verb::FsWrite { .. } => Work::Replace {
                    held: evidence,
                    path,
                    bytes: prepared
                        .content
                        .ok_or_else(|| "write content missing".to_string())?,
                    check: prepared.check,
                },
                _ => return Err("unexpected mutation operation".into()),
            },
            Granted::Parent(parent_path) => {
                let parent = maknae_io::verify_mutation_directory(evidence)
                    .map_err(|e| e.to_string())?
                    .with_deadline(deadline);
                let leaf = prepared.components[0].clone();
                match prepared.request {
                    _ if parent.path() != parent_path => Work::Withheld {
                        path: parent_path.join(&leaf),
                    },
                    proto::Verb::FsWrite {
                        mode: WriteMode::CreateExclusive,
                        ..
                    } => Work::Create {
                        parent,
                        leaf,
                        bytes: prepared
                            .content
                            .ok_or_else(|| "write content missing".to_string())?,
                    },
                    proto::Verb::FsDelete {
                        recursive,
                        ref conversation,
                        ..
                    } => Work::Delete {
                        parent,
                        leaf,
                        recursive,
                        stack: Vec::new(),
                        pending: None,
                        read_first: conversation.is_some(),
                    },
                    proto::Verb::FsMkdir { parents, .. } => Work::Mkdir {
                        parent,
                        components: prepared.components.into(),
                        parents,
                    },
                    _ => return Err("unexpected mutation operation".into()),
                }
            }
        };
        Ok(Worker {
            work,
            grant,
            deadline,
            frame_cap: cap,
            next_index: 0,
            seen: HashSet::new(),
            content: None,
            page: None,
            stale: false,
            withheld: false,
            attempted: false,
            diverted: false,
            version: None,
        })
    });
    let worker = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), initialize)
        .await
        .map_err(|_| {
            "mutation directory verification timed out; no namespace effect started".to_string()
        })?
        .map_err(|e| e.to_string())??;
    Ok((worker, id, deadline))
}

#[derive(Debug, PartialEq, Eq)]
enum LostFinish {
    NoEffect,
    Stale,
    Unknown,
}

/// What an attempt whose finish report went unacknowledged may claim.
fn lost_finish(certified: bool, stale: bool) -> LostFinish {
    match (certified, stale) {
        (true, _) => LostFinish::NoEffect,
        (false, true) => LostFinish::Stale,
        (false, false) => LostFinish::Unknown,
    }
}

/// An attempt that ended before its first effect (ADR-0034 decision 7).
fn no_effect(
    reading: bool,
    writing: bool,
    why: &str,
    diag: &mut (dyn FnMut(String) + Send),
) -> Attempted {
    diag(match (reading, writing) {
        (true, _) => format!("read not performed: {why}"),
        (_, true) => format!("write not performed: {why}; nothing was written"),
        _ => format!("mutation not performed: {why}; nothing was changed"),
    });
    Attempted {
        success: false,
        content: None,
        page: None,
        stale: false,
        withheld: !reading,
        version: None,
    }
}

async fn run_attempt<S: AsyncRead + AsyncWrite + Unpin + Send>(
    prepared: PreparedMutation,
    grant: MutationGrant,
    stream: &mut S,
    cfg: &TransportConfig,
    cap: usize,
    written_at: Instant,
    diag: &mut (dyn FnMut(String) + Send),
) -> Result<Attempted, String> {
    let reading = matches!(prepared.request, proto::Verb::Read { .. });
    let writing = matches!(prepared.request, proto::Verb::FsWrite { .. });
    let (mut worker, id, deadline) =
        match start_attempt(prepared, grant, cfg, cap, written_at).await {
            Ok(started) => started,
            Err(why) => return Ok(no_effect(reading, writing, &why, diag)),
        };
    loop {
        // The worker performs at most one effect. Dropping this waiter never
        // releases a worker to start a second effect without the durable ack.
        let task = tokio::task::spawn_blocking(move || {
            let step = worker.step();
            (worker, step)
        });
        let (mut next, step) = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task).await.map_err(|_| "mutation worker exceeded attempt window; a syscall may still complete; no automatic retry".to_string())?.map_err(|e| e.to_string())?;
        if let Some(entry) = step.effect {
            let message = batch(id, next.next_index, entry.clone());
            next.next_index += 1;
            next.seen.insert(entry.path);
            report(stream, cap, deadline, message, id, next.next_index).await?;
        }
        if let Some((outcome, at)) = step.finish {
            let outcome = if outcome == ReportedFinish::OsRefused && next.next_index > 0 {
                ReportedFinish::Partial
            } else {
                outcome
            };
            let reported = report(
                stream,
                cap,
                deadline,
                finished(id, next.next_index, outcome, at),
                id,
                next.next_index,
            )
            .await;
            if let Err(why) = reported {
                return match lost_finish(next.withheld, next.stale) {
                    LostFinish::NoEffect => {
                        Ok(no_effect(reading, writing && !next.diverted, &why, diag))
                    }
                    LostFinish::Stale => Ok(Attempted {
                        success: false,
                        content: None,
                        page: None,
                        stale: true,
                        withheld: false,
                        version: None,
                    }),
                    LostFinish::Unknown => Err(why),
                };
            }
            if let Some(line) = stop_line(
                outcome,
                reading,
                writing && !next.diverted,
                next.stale,
                next.withheld,
                next.next_index,
            ) {
                diag(line);
            }
            return Ok(Attempted {
                success: outcome == ReportedFinish::Success,
                content: next.content.take(),
                page: next.page.take(),
                stale: next.stale,
                withheld: next.withheld,
                version: next.version,
            });
        }
        worker = next;
    }
}
#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    #[test]
    fn a_stale_refusal_prints_nothing_and_other_stops_still_do() {
        use ReportedFinish::*;
        assert_eq!(stop_line(Success, false, true, false, false, 1), None);
        assert_eq!(stop_line(Success, true, false, false, false, 1), None);
        assert_eq!(stop_line(PathChanged, false, true, true, false, 0), None);
        assert_eq!(
            stop_line(PathChanged, false, true, false, false, 0).as_deref(),
            Some("mutation stopped: PathChanged; 0 effect(s) reported")
        );
        assert_eq!(
            stop_line(OsRefused, true, false, false, false, 0).as_deref(),
            Some("read not performed: OsRefused")
        );
        assert_eq!(
            stop_line(Partial, false, true, false, false, 2).as_deref(),
            Some("mutation stopped: Partial; 2 effect(s) reported")
        );
        assert_eq!(
            stop_line(OsRefused, false, true, false, true, 0).as_deref(),
            Some("write not performed: OsRefused; nothing was written")
        );
        assert_eq!(
            stop_line(PathChanged, false, false, false, true, 0).as_deref(),
            Some("mutation not performed: PathChanged; nothing was changed")
        );
    }
    #[test]
    fn a_replace_is_withheld_only_when_refused_before_any_write() {
        let failed = |state, source, before_write| MutationFailure {
            state,
            at: "/sentinel-617".into(),
            source,
            before_write,
        };
        let denied = || IoError::Io {
            path: "/sentinel-617".into(),
            kind: IoKind::PermissionDenied,
        };
        let stale = || IoError::StaleBase {
            path: "/sentinel-617".into(),
        };
        assert_eq!(
            refused_replace(&failed(EffectState::NoEffect, stale(), true), || true),
            (true, false)
        );
        assert_eq!(
            refused_replace(&failed(EffectState::NoEffect, stale(), true), || false),
            (false, true)
        );
        assert_eq!(
            refused_replace(&failed(EffectState::NoEffect, denied(), true), || true),
            (false, true)
        );
        for state in [
            EffectState::NoEffect,
            EffectState::Partial,
            EffectState::DurabilityUnknown,
        ] {
            assert_eq!(
                refused_replace(&failed(state, denied(), false), || true),
                (false, false),
                "{state:?}: a write syscall may have reached the file"
            );
        }
    }
    fn prepare(request: proto::Verb, content: Option<proto::Bytes>) -> Option<PreparedMutation> {
        prepare_checked(request, content, WriteCheck::Unchecked)
    }
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "maknae-mutation-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&p).unwrap();
            Self(p.canonicalize().unwrap())
        }
        fn path(&self, leaf: &str) -> String {
            self.0.join(leaf).to_str().unwrap().into()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn write(path: String) -> proto::Verb {
        proto::Verb::FsWrite {
            path,
            content_length: 9,
            mode: proto::WriteMode::Existing,
            conversation: None,
        }
    }
    fn prepare_write(path: String) -> Option<PreparedMutation> {
        prepare(
            write(path),
            Some(proto::Bytes::new(zeroize::Zeroizing::new(
                b"new bytes".to_vec(),
            ))),
        )
    }
    fn list(path: String, after: Option<&str>) -> proto::Verb {
        proto::Verb::FsList {
            path,
            after: after.map(str::to_string),
            conversation: None,
        }
    }
    fn page(names: &[&str], truncated: bool) -> proto::ListGrant {
        proto::ListGrant {
            entries: names
                .iter()
                .map(|n| proto::ListEntry {
                    name: (*n).into(),
                    dir: false,
                })
                .collect(),
            truncated,
        }
    }
    fn reply(result: proto::RespResult) -> Vec<u8> {
        proto::encode_response(&proto::Response::new(proto::PROTOCOL_VERSION, result, None))
            .unwrap()
    }
    /// Plays the kernel: answers each chunk with `answer`, or stops when it says nothing.
    async fn listed(
        prepared: PreparedMutation,
        dir: &str,
        mut answer: impl FnMut(&proto::ListChunk) -> Option<Vec<u8>> + Send + 'static,
    ) -> (
        Result<Result<proto::ListGrant, proto::ProtoError>, String>,
        Vec<proto::ListChunk>,
        Vec<String>,
    ) {
        let (mut client, mut server) = tokio::io::duplex(1 << 20);
        let kernel = tokio::spawn(async move {
            let mut chunks = Vec::new();
            while let Ok(bytes) = read_frame(&mut server, proto::ATTEMPT_REQUEST_MAX).await {
                let chunk = proto::decode_list_chunk(&bytes).unwrap();
                let said = answer(&chunk);
                chunks.push(chunk);
                match said {
                    Some(frame) => write_frame(&mut server, &frame).await.unwrap(),
                    None => break,
                }
            }
            chunks
        });
        let mut lines = Vec::new();
        let result = execute_list(
            prepared,
            read_grant(dir, 0),
            &mut client,
            &TransportConfig::default(),
            crate::send::WriteCompleted::for_test(Instant::now()),
            &mut |l| lines.push(l),
        )
        .await;
        drop(client);
        (result, kernel.await.unwrap(), lines)
    }
    #[test]
    fn a_listing_is_prepared_on_a_search_only_directory_and_a_missing_one_goes_unarmed() {
        let d = Fixture::new();
        let prepared = prepare(list(d.0.to_str().unwrap().into(), None), None).unwrap();
        let fd = prepared.descriptor().unwrap().expect("armed");
        maknae_io::refuse_enumerable(fd.as_fd(), &d.0).expect("search only");
        let missing = prepare(list(d.path("list-161-missing"), None), None).unwrap();
        assert!(missing.descriptor().unwrap().is_none());
        assert!(missing.preparation_error().is_some());
    }
    #[test]
    fn listing_chunks_fit_the_frame_cap_and_keep_the_order() {
        let entries: Vec<maknae_io::ListedEntry> = (0..2000)
            .map(|i| maknae_io::ListedEntry {
                name: format!("{i:05}{}", "x".repeat(200)),
                dir: i % 2 == 0,
            })
            .collect();
        let chunks = list_chunks(entries.clone(), 3, 5, proto::ATTEMPT_REQUEST_MAX);
        assert!(chunks.len() > 1);
        for (i, c) in chunks.iter().enumerate() {
            let last = i == chunks.len() - 1;
            assert!(proto::encode_list_chunk(c).unwrap().len() <= proto::ATTEMPT_REQUEST_MAX);
            assert!(!c.entries.is_empty());
            assert_eq!(
                (c.last, c.dropped, c.vanished),
                (last, if last { 3 } else { 0 }, if last { 5 } else { 0 })
            );
        }
        let sent: Vec<(String, bool)> = chunks
            .into_iter()
            .flat_map(|c| c.entries)
            .map(|e| (e.name, e.dir))
            .collect();
        let want: Vec<(String, bool)> = entries.into_iter().map(|e| (e.name, e.dir)).collect();
        assert_eq!(sent, want);
        let empty = list_chunks(Vec::new(), 0, 0, proto::ATTEMPT_REQUEST_MAX);
        assert_eq!(
            empty,
            [proto::ListChunk {
                entries: Vec::new(),
                last: true,
                dropped: 0,
                unlisted: false,
                vanished: 0,
            }]
        );
    }
    #[tokio::test]
    async fn a_listing_releases_the_acknowledged_page_and_tells_the_user_what_was_withheld() {
        let d = Fixture::new();
        for n in ["a", "b", "c", "d"] {
            std::fs::write(d.path(n), b"x").unwrap();
        }
        let dir = d.0.to_str().unwrap().to_string();
        let prepared = prepare(list(dir.clone(), Some("a")), None).unwrap();
        let (result, chunks, lines) = listed(prepared, &dir, |chunk| {
            assert!(chunk.last);
            Some(reply(proto::RespResult::Ok(proto::Payload::ListGrant(
                page(&["b", "d"], false),
            ))))
        })
        .await;
        assert_eq!(result.unwrap().unwrap(), page(&["b", "d"], false));
        let names: Vec<&str> = chunks[0].entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c", "d"], "every name, in byte order");
        assert_eq!(lines, ["maknae: 1 entry not released"]);
    }
    #[tokio::test]
    async fn a_page_the_kernel_fills_mid_stream_is_released_truncated_and_ends_the_sending() {
        let d = Fixture::new();
        let long = "x".repeat(120);
        for i in 0..1500 {
            std::fs::write(d.0.join(format!("{i:05}{long}")), b"x").unwrap();
        }
        let dir = d.0.to_str().unwrap().to_string();
        let mut seen: Vec<proto::ListEntry> = Vec::new();
        let (result, chunks, lines) = listed(
            prepare(list(dir.clone(), None), None).unwrap(),
            &dir,
            move |c| {
                seen.extend(c.entries.iter().cloned());
                Some(reply(proto::RespResult::Ok(
                    if seen.len() > proto::LIST_RELEASE_MAX {
                        proto::Payload::ListGrant(proto::ListGrant {
                            entries: seen[..proto::LIST_RELEASE_MAX].to_vec(),
                            truncated: true,
                        })
                    } else {
                        proto::Payload::ListContinue
                    },
                )))
            },
        )
        .await;
        let page = result.unwrap().unwrap();
        assert!(page.truncated);
        assert_eq!(page.entries.len(), proto::LIST_RELEASE_MAX);
        assert_eq!(page.entries[0].name, format!("00000{long}"));
        let sent: usize = chunks.iter().map(|c| c.entries.len()).sum();
        assert!(
            sent > proto::LIST_RELEASE_MAX && sent < 1500,
            "sending stopped at the page: {sent}"
        );
        assert!(
            chunks.iter().all(|c| !c.last),
            "the last chunk was never sent"
        );
        assert!(lines.is_empty(), "{lines:?}");
    }
    #[tokio::test]
    async fn nothing_is_released_before_the_acknowledgement() {
        let d = Fixture::new();
        std::fs::write(d.path("unreleased-161"), b"x").unwrap();
        let dir = d.0.to_str().unwrap().to_string();
        let (result, chunks, _) = listed(
            prepare(list(dir.clone(), None), None).unwrap(),
            &dir,
            |_| None,
        )
        .await;
        assert_eq!(chunks.len(), 1);
        assert!(
            result.is_err(),
            "no page without the kernel's answer: {result:?}"
        );

        let (result, _, _) = listed(
            prepare(list(dir.clone(), None), None).unwrap(),
            &dir,
            |_| {
                Some(reply(proto::RespResult::Ok(proto::Payload::ListGrant(
                    page(&["never-reported"], false),
                ))))
            },
        )
        .await;
        assert!(
            result.as_ref().is_err_and(|e| e.contains("did not report")),
            "{result:?}"
        );

        let (result, _, _) = listed(
            prepare(list(dir.clone(), None), None).unwrap(),
            &dir,
            |_| Some(reply(proto::RespResult::Ok(proto::Payload::ListContinue))),
        )
        .await;
        assert!(
            result.is_err(),
            "a continuation after the last chunk releases nothing"
        );

        let refused = proto::ProtoError {
            code: proto::ProtoErrCode::Unauthorized,
            message: "listing order violated".into(),
        };
        let answer = refused.clone();
        let (result, _, _) = listed(
            prepare(list(dir.clone(), None), None).unwrap(),
            &dir,
            move |_| Some(reply(proto::RespResult::Err(answer.clone()))),
        )
        .await;
        assert_eq!(result.unwrap(), Err(refused));
    }
    #[tokio::test]
    async fn a_directory_swapped_after_delegation_is_refused_and_nothing_is_sent() {
        let d = Fixture::new();
        let dir = d.path("swapped-161");
        std::fs::create_dir(&dir).unwrap();
        let prepared = prepare(list(dir.clone(), None), None).unwrap();
        std::fs::rename(&dir, d.path("moved-161")).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(Path::new(&dir).join("planted-161"), b"x").unwrap();
        let (result, chunks, _) = listed(prepared, &dir, |_| {
            Some(reply(proto::RespResult::Err(proto::ProtoError {
                code: proto::ProtoErrCode::Unauthorized,
                message: "unlisted".into(),
            })))
        })
        .await;
        assert_eq!(
            chunks,
            [proto::ListChunk {
                entries: Vec::new(),
                last: true,
                dropped: 0,
                unlisted: true,
                vanished: 0,
            }],
            "the kernel is told the subject could not list, and nothing else"
        );
        let why = result.unwrap_err();
        assert!(why.starts_with("list not performed:"), "{why}");
    }
    #[tokio::test]
    async fn non_utf8_entry_names_are_dropped_by_the_subject_and_counted() {
        let d = Fixture::new();
        std::fs::write(d.path("plain-161"), b"x").unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            std::fs::write(d.0.join(std::ffi::OsStr::from_bytes(b"\xff-161")), b"x").unwrap();
        }
        let dir = d.0.to_str().unwrap().to_string();
        let (result, chunks, lines) =
            listed(prepare(list(dir.clone(), None), None).unwrap(), &dir, |c| {
                Some(reply(proto::RespResult::Ok(proto::Payload::ListGrant(
                    proto::ListGrant {
                        entries: c.entries.clone(),
                        truncated: false,
                    },
                ))))
            })
            .await;
        assert_eq!(result.unwrap().unwrap(), page(&["plain-161"], false));
        let dropped = u32::from(cfg!(target_os = "linux"));
        assert_eq!(chunks[0].dropped, dropped);
        assert_eq!(
            lines,
            (dropped == 1)
                .then(|| "maknae: 1 entry with a non-UTF-8 name not listed".to_string())
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
    #[test]
    fn the_user_is_told_what_the_subject_could_not_list() {
        assert!(unlisted_lines(0, 0).is_empty());
        assert_eq!(
            unlisted_lines(1, 2),
            [
                "maknae: 1 entry with a non-UTF-8 name not listed",
                "maknae: 2 entries changed while being listed and not listed",
            ]
        );
        assert_eq!(
            unlisted_lines(0, 1),
            ["maknae: 1 entry changed while being listed and not listed"]
        );
    }
    #[test]
    fn the_user_is_told_only_what_the_subject_can_count() {
        let sent: Vec<proto::ListEntry> = page(&["a", "b", "c", "d", "e"], false).entries;
        assert_eq!(withheld_count(&page(&["b", "e"], false), &sent, None), 3);
        assert_eq!(
            withheld_count(&page(&["b", "e"], false), &sent, Some("a")),
            2
        );
        assert_eq!(
            withheld_count(&page(&["b"], true), &sent, None),
            1,
            "a truncated page counts only through its last name"
        );
        assert!(page_is_reported(
            &page(&["b", "e"], false),
            &sent,
            Some("a")
        ));
        assert!(!page_is_reported(&page(&["a"], false), &sent, Some("a")));
        assert!(!page_is_reported(&page(&["e", "b"], false), &sent, None));
        let mut dir = page(&["b"], false);
        dir.entries[0].dir = true;
        assert!(!page_is_reported(&dir, &sent, None));
    }
    #[test]
    fn a_stat_is_prepared_on_the_link_itself_and_a_missing_path_goes_unarmed() {
        let d = Fixture::new();
        let target = d.path("stat-161-target");
        std::fs::write(&target, b"never followed").unwrap();
        let link = d.path("stat-161-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let stat = |path: String| proto::Verb::FsStat {
            path,
            conversation: None,
        };
        let prepared = prepare(stat(link.clone()), None).expect("fs.stat is prepared");
        let fd = prepared.descriptor().unwrap().expect("armed");
        let verified = maknae_io::verify_stat_delegated(fd.as_fd()).unwrap();
        assert_eq!(verified.path, Path::new(&link));
        assert_eq!(verified.meta.kind, maknae_io::FileKind::Symlink);
        let missing = prepare(stat(d.path("stat-161-missing")), None).expect("still sent");
        assert!(missing.descriptor().unwrap().is_none());
        assert!(missing.preparation_error().is_some());
    }
    #[test]
    fn preparation_preserves_existing_sentinel_and_missing_entries() {
        let d = Fixture::new();
        let p = d.path("prepare-original-sentinel");
        std::fs::write(&p, b"original preserved bytes").unwrap();
        assert!(prepare_write(p.clone()).is_some());
        assert_eq!(std::fs::read(p).unwrap(), b"original preserved bytes");
        assert!(prepare_write(d.path("prepare-absent-sentinel")).is_some());
        assert!(!d.0.join("prepare-absent-sentinel").exists());
        assert!(prepare(
            proto::Verb::FsMkdir {
                path: d.path("prepare-parent/child"),
                parents: true,
                components: vec![],
                conversation: None,
            },
            None
        )
        .is_some());
        assert!(!d.0.join("prepare-parent").exists());
    }
    fn grant(scope: MutationScope) -> MutationGrant {
        MutationGrant {
            id: proto::MutationId {
                session_id: 991,
                intent_seq: 158,
            },
            scope,
            limits: proto::MutationLimits {
                max_effects: proto::MAX_MUTATION_EFFECTS,
                max_depth: proto::MAX_MUTATION_DEPTH,
                deadline_ms: 5000,
                max_bytes: 0,
            },
            label: maknae_proto::ObjectLabel {
                level: "UNCLASSIFIED".into(),
                categories: vec![],
            },
        }
    }
    fn mkdir(path: String, parents: bool) -> proto::Verb {
        proto::Verb::FsMkdir {
            path,
            parents,
            components: vec![],
            conversation: None,
        }
    }
    fn delete(path: String, recursive: bool) -> proto::Verb {
        proto::Verb::FsDelete {
            path,
            recursive,
            conversation: None,
        }
    }
    async fn read_frame<R: AsyncRead + Unpin>(
        r: &mut R,
        max: usize,
    ) -> Result<Vec<u8>, proto::ProtoFrameError> {
        let caps = proto::FrameCaps {
            control: max,
            attempt: max,
            prompt: max,
            launch_input: 0,
        };
        let (_, mut body) = proto::read_frame_zeroizing(r, &caps).await?;
        Ok(std::mem::take(&mut *body))
    }
    async fn write_frame<W: AsyncWrite + Unpin>(
        w: &mut W,
        body: &[u8],
    ) -> Result<(), proto::ProtoFrameError> {
        proto::write_frame(w, proto::FrameClass::Attempt, body).await
    }
    async fn acknowledged(
        prepared: PreparedMutation,
        grant: MutationGrant,
        cfg: TransportConfig,
    ) -> (Result<bool, String>, Vec<MutationReport>) {
        acknowledged_from(prepared, grant, cfg, Instant::now()).await
    }
    async fn acknowledged_with_cap(
        prepared: PreparedMutation,
        grant: MutationGrant,
        cap: usize,
    ) -> (Result<bool, String>, Vec<MutationReport>) {
        let cfg = TransportConfig::default();
        let (mut client, server) = tokio::io::duplex(65536);
        let receiver = acknowledge_all(server, proto::ATTEMPT_RESPONSE_MAX);
        let result = run_attempt(
            prepared,
            grant,
            &mut client,
            &cfg,
            cap,
            Instant::now(),
            &mut |_| {},
        )
        .await
        .map(|a| a.success);
        drop(client);
        (result, receiver.await.unwrap())
    }
    async fn acknowledged_from(
        prepared: PreparedMutation,
        grant: MutationGrant,
        cfg: TransportConfig,
        written_at: Instant,
    ) -> (Result<bool, String>, Vec<MutationReport>) {
        let (mut client, server) = tokio::io::duplex(65536);
        let receiver = acknowledge_all(server, proto::ATTEMPT_RESPONSE_MAX);
        let result = execute(
            prepared,
            grant,
            &mut client,
            &cfg,
            crate::send::WriteCompleted::for_test(written_at),
            &mut |_| {},
        )
        .await
        .map(|end| end.applied);
        drop(client);
        (result, receiver.await.unwrap())
    }
    fn acknowledge_all(
        mut server: tokio::io::DuplexStream,
        cap: usize,
    ) -> tokio::task::JoinHandle<Vec<MutationReport>> {
        tokio::spawn(async move {
            let mut reports = vec![];
            while let Ok(bytes) = read_frame(&mut server, cap).await {
                let report = proto::decode_mutation_report(&bytes).unwrap();
                let (id, next_index, terminal) = match &report {
                    MutationReport::Batch {
                        id,
                        first_index,
                        effects,
                    } => (*id, first_index + effects.len() as u32, false),
                    MutationReport::Finished { id, next_index, .. } => (*id, *next_index, true),
                };
                reports.push(report);
                write_frame(
                    &mut server,
                    &proto::encode_mutation_ack(&proto::MutationAck { id, next_index }).unwrap(),
                )
                .await
                .unwrap();
                if terminal {
                    break;
                }
            }
            reports
        })
    }
    fn read(path: String) -> Option<PreparedMutation> {
        prepare(
            proto::Verb::Read {
                path,
                conversation: None,
                page: None,
            },
            None,
        )
    }
    fn read_grant(path: &str, max_bytes: u64) -> MutationGrant {
        let mut g = grant(MutationScope::Exact {
            path: path.into(),
            effect: ReportedEffect::ReadFile,
        });
        g.limits.max_bytes = max_bytes;
        g
    }
    async fn acknowledged_read(
        prepared: PreparedMutation,
        grant: MutationGrant,
        cfg: TransportConfig,
    ) -> (Result<Option<ReadResult>, String>, Vec<MutationReport>) {
        let (mut client, server) = tokio::io::duplex(65536);
        let receiver = acknowledge_all(server, proto::ATTEMPT_RESPONSE_MAX);
        let result = execute_read(
            prepared,
            grant,
            &mut client,
            &cfg,
            crate::send::WriteCompleted::for_test(Instant::now()),
            &mut |_| {},
        )
        .await;
        drop(client);
        (result, receiver.await.unwrap())
    }
    fn paged(path: String, page: proto::PageRequest) -> Option<PreparedMutation> {
        prepare(
            proto::Verb::Read {
                path,
                conversation: None,
                page: Some(page),
            },
            None,
        )
    }
    async fn fetch_page(p: String, page: proto::PageRequest) -> Result<Option<ReadResult>, String> {
        acknowledged_read(
            paged(p.clone(), page).unwrap(),
            read_grant(&p, 65536),
            TransportConfig::default(),
        )
        .await
        .0
    }
    #[tokio::test]
    async fn a_paged_read_releases_the_page_with_its_range_lines_and_label() {
        let d = Fixture::new();
        let path = d.path("f");
        std::fs::write(&path, b"one\ntwo\nthree\n").unwrap();
        let p = path.clone();
        let page = proto::PageRequest {
            offset_line: 2,
            limit_lines: 1,
            column: 0,
        };
        let (result, reports) = acknowledged_read(
            paged(p.clone(), page).unwrap(),
            read_grant(&p, 65536),
            TransportConfig::default(),
        )
        .await;
        let read = result.unwrap().unwrap();
        assert_eq!(&read.content[..], b"two\n");
        assert_eq!(read.label.level, "UNCLASSIFIED");
        assert_eq!(
            (
                read.page.start,
                read.page.lines,
                read.page.next,
                read.page.eof
            ),
            (4, Some((2, 2)), Some((3, 0)), false)
        );
        let MutationReport::Batch { effects, .. } = &reports[0] else {
            panic!("{reports:?}")
        };
        assert_eq!(
            effects[0].range,
            Some(proto::ByteRange { start: 4, end: 8 })
        );
        assert_eq!(
            effects[0].lines,
            Some(proto::LineSpan {
                first: 2,
                last: 2,
                complete_last: true
            })
        );
    }
    #[tokio::test]
    async fn an_unpaged_read_is_the_first_page_of_the_whole_file() {
        let d = Fixture::new();
        let path = d.path("f");
        std::fs::write(&path, vec![b'w'; 100]).unwrap();
        let p = path.clone();
        let (result, _) = acknowledged_read(
            read(p.clone()).unwrap(),
            read_grant(&p, 64),
            TransportConfig::default(),
        )
        .await;
        let read = result.unwrap().unwrap();
        assert_eq!(
            (read.content.len(), read.page.next, read.page.eof),
            (64, Some((1, 64)), false)
        );
    }
    #[tokio::test]
    async fn streaming_two_megabytes_releases_every_page_after_its_ack() {
        let d = Fixture::new();
        let path = d.path("big");
        let text: Vec<u8> = (0..2 * 1024 * 1024)
            .map(|i| {
                if i % 97 == 96 {
                    b'\n'
                } else {
                    b'a' + (i % 26) as u8
                }
            })
            .collect();
        std::fs::write(&path, &text).unwrap();
        let p = path.clone();
        let (mut out, mut fetched) = (Vec::new(), 0usize);
        let ok = stream_pages(
            |page| {
                fetched += 1;
                fetch_page(p.clone(), page)
            },
            &mut out,
        )
        .await
        .unwrap();
        assert!(ok);
        assert_eq!(out, text);
        assert!(fetched >= text.len() / 65536);
    }
    #[tokio::test]
    async fn an_unacknowledged_page_stops_the_stream_with_only_earlier_pages_written() {
        let d = Fixture::new();
        let path = d.path("f");
        let text = vec![b'q'; 3 * 65536];
        std::fs::write(&path, &text).unwrap();
        let p = path.clone();
        let (mut out, mut n) = (Vec::new(), 0);
        let r = stream_pages(
            |page| {
                n += 1;
                let (p, fail) = (p.clone(), n == 2);
                async move {
                    if fail {
                        Err("mutation ack missing".to_string())
                    } else {
                        fetch_page(p, page).await
                    }
                }
            },
            &mut out,
        )
        .await;
        assert!(r.is_err());
        assert_eq!(out, text[..65536]);
    }
    #[tokio::test]
    async fn a_stream_over_a_file_truncated_between_pages_stops() {
        let d = Fixture::new();
        let path = d.path("f");
        std::fs::write(&path, vec![b't'; 3 * 65536]).unwrap();
        let p = path.clone();
        let (mut out, mut n) = (Vec::new(), 0);
        let r = stream_pages(
            |page| {
                n += 1;
                if n == 2 {
                    std::fs::write(&path, b"short").unwrap();
                }
                fetch_page(p.clone(), page)
            },
            &mut out,
        )
        .await;
        assert!(r.unwrap_err().contains("changed"));
        assert_eq!(out.len(), 65536);
    }
    #[tokio::test]
    async fn a_stream_stops_when_the_file_is_replaced_between_pages() {
        let d = Fixture::new();
        let path = d.path("f");
        let other = d.path("g");
        std::fs::write(&path, vec![b'a'; 3 * 65536]).unwrap();
        std::fs::write(&other, vec![b'b'; 3 * 65536]).unwrap();
        let p = path.clone();
        let (mut out, mut n) = (Vec::new(), 0);
        let r = stream_pages(
            |page| {
                n += 1;
                if n == 2 {
                    std::fs::rename(&other, &path).unwrap();
                }
                fetch_page(p.clone(), page)
            },
            &mut out,
        )
        .await;
        assert!(r.unwrap_err().contains("changed"));
        assert_eq!(out, vec![b'a'; 65536]);
    }
    #[tokio::test]
    async fn a_stream_stops_when_the_file_changes_in_place_between_pages() {
        let d = Fixture::new();
        let path = d.path("f");
        std::fs::write(&path, vec![b'a'; 3 * 65536]).unwrap();
        let p = path.clone();
        let (mut out, mut n) = (Vec::new(), 0);
        let r = stream_pages(
            |page| {
                n += 1;
                if n == 2 {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(b"more")
                        .unwrap();
                }
                fetch_page(p.clone(), page)
            },
            &mut out,
        )
        .await;
        assert!(r.unwrap_err().contains("changed"));
        assert_eq!(out, vec![b'a'; 65536]);
    }
    #[test]
    fn a_read_result_debug_names_its_length_and_never_its_bytes() {
        let r = ReadResult {
            content: maknae_io::Zeroizing::new(b"RESULT-DEBUG-SENTINEL".to_vec()),
            label: proto::ObjectLabel {
                level: "UNCLASSIFIED".into(),
                categories: vec![],
            },
            page: PageMeta {
                start: 0,
                lines: None,
                complete_last: true,
                next: None,
                eof: true,
                version: maknae_io::FileVersion::default(),
            },
        };
        let shown = format!("{r:?}");
        assert!(shown.contains("<21 bytes>"), "{shown}");
        assert!(!shown.contains("SENTINEL"), "{shown}");
        assert!(!shown.contains("Zeroizing"), "{shown}");
    }
    #[tokio::test]
    async fn a_stream_stops_when_a_page_does_not_advance() {
        let label = proto::ObjectLabel {
            level: "UNCLASSIFIED".into(),
            categories: vec![],
        };
        let (mut out, mut calls) = (Vec::new(), 0);
        let r = stream_pages(
            |_| {
                calls += 1;
                assert!(calls < 10, "the stream did not stop");
                let label = label.clone();
                async move {
                    Ok(Some(ReadResult {
                        content: maknae_io::Zeroizing::new(b"x".to_vec()),
                        label,
                        page: PageMeta {
                            start: 0,
                            lines: Some((1, 1)),
                            complete_last: false,
                            next: Some((1, 0)),
                            eof: false,
                            version: maknae_io::FileVersion::default(),
                        },
                    }))
                }
            },
            &mut out,
        )
        .await;
        assert!(r.unwrap_err().contains("did not advance"));
    }
    #[tokio::test]
    async fn read_reports_its_length_then_success_and_returns_the_bytes() {
        let d = Fixture::new();
        let path = d.path("read-sentinel");
        std::fs::write(&path, b"read sentinel bytes").unwrap();
        let g = read_grant(&path, 65536);
        let id = g.id;
        let (result, reports) =
            acknowledged_read(read(path.clone()).unwrap(), g, TransportConfig::default()).await;
        assert_eq!(
            &result.unwrap().unwrap().content[..],
            b"read sentinel bytes"
        );
        assert_eq!(
            reports,
            vec![
                MutationReport::Batch {
                    id,
                    first_index: 0,
                    effects: vec![EffectEntry {
                        path: path.clone(),
                        effect: ReportedEffect::ReadFile,
                        length: Some(19),
                        range: Some(proto::ByteRange { start: 0, end: 19 }),
                        lines: Some(proto::LineSpan {
                            first: 1,
                            last: 1,
                            complete_last: true,
                        }),
                    }],
                },
                MutationReport::Finished {
                    id,
                    next_index: 1,
                    outcome: ReportedFinish::Success,
                    stopped_at: None,
                },
            ]
        );
        assert_eq!(std::fs::read(path).unwrap(), b"read sentinel bytes");
    }
    #[tokio::test]
    async fn a_read_over_the_grant_limit_releases_the_first_page_with_next() {
        let d = Fixture::new();
        let path = d.path("read-limit-sentinel");
        std::fs::write(&path, b"read sentinel bytes").unwrap();
        let g = read_grant(&path, 18);
        let (result, reports) =
            acknowledged_read(read(path.clone()).unwrap(), g, TransportConfig::default()).await;
        let read = result.unwrap().unwrap();
        assert_eq!(&read.content[..], b"read sentinel byte");
        assert_eq!(read.page.next, Some((1, 18)));
        let MutationReport::Batch { effects, .. } = &reports[0] else {
            panic!("{reports:?}")
        };
        assert_eq!(
            effects[0].range,
            Some(proto::ByteRange { start: 0, end: 18 })
        );
    }
    #[tokio::test]
    async fn a_renamed_read_target_reports_path_changed_and_returns_nothing() {
        let d = Fixture::new();
        let path = d.path("read-rename-sentinel");
        std::fs::write(&path, b"moved read bytes").unwrap();
        let prepared = read(path.clone()).unwrap();
        std::fs::rename(&path, d.path("read-moved-sentinel")).unwrap();
        let (result, reports) = acknowledged_read(
            prepared,
            read_grant(&path, 65536),
            TransportConfig::default(),
        )
        .await;
        assert!(matches!(result, Ok(None)));
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::PathChanged,
                ..
            }]
        ));
    }
    #[tokio::test]
    async fn an_unacknowledged_success_releases_no_content() {
        let d = Fixture::new();
        let path = d.path("read-unacknowledged-sentinel");
        std::fs::write(&path, b"withheld bytes").unwrap();
        let (mut client, mut server) = tokio::io::duplex(65536);
        let receiver = tokio::spawn(async move {
            let bytes = read_frame(&mut server, 65536).await.unwrap();
            let report = proto::decode_mutation_report(&bytes).unwrap();
            let MutationReport::Batch { id, .. } = report else {
                panic!("expected the read batch first: {report:?}")
            };
            write_frame(
                &mut server,
                &proto::encode_mutation_ack(&proto::MutationAck { id, next_index: 1 }).unwrap(),
            )
            .await
            .unwrap();
            let _finished = read_frame(&mut server, 65536).await;
        });
        let result = execute_read(
            read(path.clone()).unwrap(),
            read_grant(&path, 65536),
            &mut client,
            &TransportConfig::default(),
            crate::send::WriteCompleted::for_test(Instant::now()),
            &mut |_| {},
        )
        .await;
        drop(client);
        receiver.await.unwrap();
        assert!(result.is_err(), "content released without an ack");
    }
    #[test]
    fn preparation_keeps_evidence_and_never_reinterprets_other_open_errors() {
        let d = Fixture::new();
        std::fs::write(d.path("original"), b"unchanged").unwrap();
        let p = prepare_write(d.path("original")).unwrap();
        assert!(matches!(
            p.request(),
            proto::Verb::FsWrite {
                mode: WriteMode::Existing,
                ..
            }
        ));
        assert!(p.descriptor().unwrap().is_some());
        assert_eq!(p.preparation_error(), None);
        let absent = prepare_write(d.path("absent")).unwrap();
        assert!(matches!(
            absent.request(),
            proto::Verb::FsWrite {
                mode: WriteMode::CreateExclusive,
                ..
            }
        ));
        let directory = prepare_write(d.0.to_str().unwrap().into()).unwrap();
        assert!(matches!(
            directory.request(),
            proto::Verb::FsWrite {
                mode: WriteMode::Existing,
                ..
            }
        ));
        assert!(directory.descriptor().unwrap().is_some());
        let beneath_file = prepare_write(d.path("original/child")).unwrap();
        assert!(matches!(
            beneath_file.request(),
            proto::Verb::FsWrite {
                mode: WriteMode::Existing,
                ..
            }
        ));
        assert!(beneath_file.preparation_error().is_some());
        assert!(beneath_file.descriptor().unwrap().is_none());
        let malformed = prepare(mkdir(d.path(".."), true), None).unwrap();
        assert!(malformed.preparation_error().is_some());
        assert!(prepare(proto::Verb::Ping, None).is_none());
    }
    #[test]
    fn arming_diagnostic_is_todays_line() {
        let d = Fixture::new();
        std::fs::write(d.path("original"), b"unchanged").unwrap();
        let beneath_file = prepare_write(d.path("original/child")).unwrap();
        let error = beneath_file.preparation_error().unwrap().to_string();
        assert_eq!(
            arming_diagnostic(&beneath_file),
            Some(format!(
                "maknae: cannot prepare filesystem operation: {error}"
            ))
        );
    }
    #[test]
    fn arming_diagnostic_is_none_without_an_error() {
        let d = Fixture::new();
        std::fs::write(d.path("original"), b"unchanged").unwrap();
        let p = prepare_write(d.path("original")).unwrap();
        assert_eq!(arming_diagnostic(&p), None);
    }
    async fn acknowledged_end(
        prepared: PreparedMutation,
        grant: MutationGrant,
    ) -> (Result<WriteEnd, String>, Vec<MutationReport>) {
        let cfg = TransportConfig::default();
        let (mut client, server) = tokio::io::duplex(65536);
        let receiver = acknowledge_all(server, proto::ATTEMPT_RESPONSE_MAX);
        let result = execute(
            prepared,
            grant,
            &mut client,
            &cfg,
            crate::send::WriteCompleted::for_test(Instant::now()),
            &mut |_| {},
        )
        .await;
        drop(client);
        (result, receiver.await.unwrap())
    }
    fn checked_write(path: String, check: WriteCheck) -> PreparedMutation {
        prepare_checked(
            write(path),
            Some(proto::Bytes::new(zeroize::Zeroizing::new(
                b"agent bytes".to_vec(),
            ))),
            check,
        )
        .unwrap()
    }
    fn key_of(path: &str) -> [i64; 7] {
        maknae_io::FileVersion::of(&nix::sys::stat::stat(path).unwrap()).key()
    }
    fn replace_grant(path: &str) -> MutationGrant {
        grant(MutationScope::Exact {
            path: path.to_string(),
            effect: ReportedEffect::ReplacedFile,
        })
    }
    fn create_grant(path: &str) -> MutationGrant {
        grant(MutationScope::Exact {
            path: path.to_string(),
            effect: ReportedEffect::CreatedFile,
        })
    }
    fn stopped_path_changed_with_no_effect(reports: &[MutationReport]) -> bool {
        matches!(
            reports,
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::PathChanged,
                ..
            }]
        )
    }
    #[tokio::test]
    async fn an_unread_check_refuses_an_existing_file_leaving_it_intact() {
        let d = Fixture::new();
        let path = d.path("unread-check-sentinel");
        std::fs::write(&path, b"the user's bytes").unwrap();
        let (end, reports) = acknowledged_end(
            checked_write(path.clone(), WriteCheck::Unread),
            replace_grant(&path),
        )
        .await;
        let end = end.unwrap();
        assert!(!end.applied && end.stale, "{end:?}");
        assert!(stopped_path_changed_with_no_effect(&reports), "{reports:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"the user's bytes");
    }
    #[tokio::test]
    async fn a_stale_read_check_refuses_and_a_fresh_one_replaces() {
        let d = Fixture::new();
        let path = d.path("read-check-sentinel");
        std::fs::write(&path, b"first").unwrap();
        let read = key_of(&path);
        std::fs::write(&path, b"edited out of band").unwrap();
        let (end, reports) = acknowledged_end(
            checked_write(path.clone(), WriteCheck::Read(read)),
            replace_grant(&path),
        )
        .await;
        let end = end.unwrap();
        assert!(!end.applied && end.stale, "{end:?}");
        assert!(stopped_path_changed_with_no_effect(&reports), "{reports:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"edited out of band");
        let fresh = key_of(&path);
        let (end, _) = acknowledged_end(
            checked_write(path.clone(), WriteCheck::Read(fresh)),
            replace_grant(&path),
        )
        .await;
        let end = end.unwrap();
        assert!(end.applied && !end.stale, "{end:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"agent bytes");
        assert_eq!(end.version, Some(key_of(&path)));
    }
    #[tokio::test]
    async fn an_unchecked_write_replaces_an_existing_file() {
        let d = Fixture::new();
        let path = d.path("unchecked-sentinel");
        std::fs::write(&path, b"never read by anyone").unwrap();
        let (end, _) = acknowledged_end(
            checked_write(path.clone(), WriteCheck::Unchecked),
            replace_grant(&path),
        )
        .await;
        assert!(end.unwrap().applied);
        assert_eq!(std::fs::read(&path).unwrap(), b"agent bytes");
    }
    #[tokio::test]
    async fn unread_and_read_checks_create_an_absent_file() {
        let d = Fixture::new();
        for (name, check) in [
            ("created-unread", WriteCheck::Unread),
            ("created-read", WriteCheck::Read([9; 7])),
        ] {
            let path = d.path(name);
            let (end, _) =
                acknowledged_end(checked_write(path.clone(), check), create_grant(&path)).await;
            let end = end.unwrap();
            assert!(end.applied && !end.stale, "{name}: {end:?}");
            assert_eq!(std::fs::read(&path).unwrap(), b"agent bytes");
            assert_eq!(end.version, Some(key_of(&path)), "{name}");
        }
    }
    #[tokio::test]
    async fn a_renamed_target_with_an_unread_check_is_path_changed_not_stale() {
        let d = Fixture::new();
        let path = d.path("unread-rename-sentinel");
        std::fs::write(&path, b"moved bytes").unwrap();
        let prepared = checked_write(path.clone(), WriteCheck::Unread);
        std::fs::rename(&path, d.path("unread-moved")).unwrap();
        let (end, reports) = acknowledged_end(prepared, replace_grant(&path)).await;
        let end = end.unwrap();
        assert!(!end.applied && !end.stale, "{end:?}");
        assert!(stopped_path_changed_with_no_effect(&reports), "{reports:?}");
    }
    #[tokio::test]
    async fn a_read_only_target_with_an_unread_check_is_os_refused_not_stale() {
        if nix::unistd::geteuid().is_root() {
            panic!("a_read_only_target_with_an_unread_check_is_os_refused_not_stale: running as root, which writes a 0400 file and voids the premise; run as an unprivileged user");
        }
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        let path = d.path("unread-read-only-sentinel");
        std::fs::write(&path, b"read only").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let (end, reports) = acknowledged_end(
            checked_write(path.clone(), WriteCheck::Unread),
            replace_grant(&path),
        )
        .await;
        let end = end.unwrap();
        assert!(!end.applied && !end.stale, "{end:?}");
        assert!(
            matches!(
                &reports[..],
                [MutationReport::Finished {
                    outcome: ReportedFinish::OsRefused,
                    ..
                }]
            ),
            "{reports:?}"
        );
    }
    fn the_model_is_told(end: WriteEnd) -> maknae_agent::plane::WriteOutcome {
        maknae_agent::wire::write_outcome(Ok(maknae_agent::wire::WireOutcome::WriteDone {
            applied: end.applied,
            stale: end.stale,
            withheld: end.withheld,
            version: end.version,
        }))
    }
    #[tokio::test]
    async fn a_write_to_a_readable_unread_file_still_says_unread() {
        let d = Fixture::new();
        for (name, check) in [
            ("readable-unread-sentinel", WriteCheck::Unread),
            ("readable-stale-sentinel", WriteCheck::Read([9; 7])),
        ] {
            let path = d.path(name);
            std::fs::write(&path, b"readable").unwrap();
            let (end, _) =
                acknowledged_end(checked_write(path.clone(), check), replace_grant(&path)).await;
            let end = end.unwrap();
            assert!(
                !end.applied && end.stale && !end.withheld,
                "{name}: {end:?}"
            );
            assert_eq!(
                the_model_is_told(end),
                maknae_agent::plane::WriteOutcome::Stale
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"readable");
        }
    }
    #[tokio::test]
    async fn a_write_to_a_file_the_os_will_not_let_the_loop_read_answers_unavailable() {
        if nix::unistd::geteuid().is_root() {
            panic!("a_write_to_a_file_the_os_will_not_let_the_loop_read_answers_unavailable: running as root, which reads a 0200 file and voids the premise; run as an unprivileged user");
        }
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        for (name, check) in [
            ("write-only-unread-sentinel", WriteCheck::Unread),
            ("write-only-stale-sentinel", WriteCheck::Read([9; 7])),
        ] {
            let path = d.path(name);
            std::fs::write(&path, b"write only").unwrap();
            let armed_while_readable = checked_write(path.clone(), check);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200)).unwrap();
            #[cfg(target_os = "macos")]
            assert!(
                checked_write(path.clone(), check)
                    .descriptor()
                    .unwrap()
                    .is_none(),
                "{name}: macOS arms with O_RDONLY, so the request goes out unarmed"
            );
            let (end, _) = acknowledged_end(armed_while_readable, replace_grant(&path)).await;
            let end = end.unwrap();
            assert!(
                !end.applied && !end.stale && end.withheld,
                "{name}: {end:?}"
            );
            assert_eq!(
                the_model_is_told(end),
                maknae_agent::plane::WriteOutcome::Unavailable
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"write only", "{name}");
        }
    }
    #[tokio::test]
    async fn a_write_to_an_existing_mode_0000_file_answers_unavailable() {
        if nix::unistd::geteuid().is_root() {
            panic!("a_write_to_an_existing_mode_0000_file_answers_unavailable: running as root, which opens a 0000 file and voids the premise; run as an unprivileged user");
        }
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        let path = d.path("mode-0000-sentinel");
        std::fs::write(&path, b"no access").unwrap();
        let fresh = key_of(&path);
        for check in [
            WriteCheck::Read(fresh),
            WriteCheck::Unread,
            WriteCheck::Unchecked,
        ] {
            let armed_while_readable = checked_write(path.clone(), check);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let (end, reports) = acknowledged_end(armed_while_readable, replace_grant(&path)).await;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let end = end.unwrap();
            assert!(
                !end.applied && !end.stale && end.withheld,
                "{check:?}: {end:?}"
            );
            assert!(
                matches!(
                    &reports[..],
                    [MutationReport::Finished {
                        next_index: 0,
                        outcome: ReportedFinish::OsRefused,
                        ..
                    }]
                ),
                "{reports:?}"
            );
            assert_eq!(
                the_model_is_told(end),
                maknae_agent::plane::WriteOutcome::Unavailable
            );
            use maknae_agent::render::{render, ToolOutcome};
            assert_eq!(
                render(&ToolOutcome::WriteUnavailable, 1).as_str(),
                render(&ToolOutcome::ReadUnavailable, 1).as_str()
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"no access");
        }
    }
    #[tokio::test]
    async fn a_create_refused_before_any_inode_answers_unavailable_and_a_denied_one_unknown() {
        if nix::unistd::geteuid().is_root() {
            panic!("a_create_refused_before_any_inode_answers_unavailable_and_a_denied_one_unknown: running as root, which writes a 0500 directory and voids the premise; run as an unprivileged user");
        }
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        let link = d.path("dangling-link-sentinel");
        std::os::unix::fs::symlink(d.path("listed-target-sentinel"), &link).unwrap();
        let locked = d.path("locked-parent");
        std::fs::create_dir(&locked).unwrap();
        let in_locked = format!("{locked}/created-sentinel");
        let mut told = Vec::new();
        for path in [link.clone(), in_locked.clone()] {
            let prepared = checked_write(path.clone(), WriteCheck::Unread);
            assert!(
                matches!(
                    prepared.request(),
                    proto::Verb::FsWrite {
                        mode: WriteMode::CreateExclusive,
                        ..
                    }
                ),
                "{path}: premise: the create lane"
            );
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
            let (end, reports) = acknowledged_end(prepared, create_grant(&path)).await;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
            let end = end.unwrap();
            assert!(!end.applied, "{path}: {end:?}");
            assert!(
                matches!(
                    &reports[..],
                    [MutationReport::Finished { next_index: 0, .. }]
                ),
                "{path}: {reports:?}"
            );
            told.push(the_model_is_told(end));
        }
        assert_eq!(
            told,
            vec![
                maknae_agent::plane::WriteOutcome::Unavailable,
                maknae_agent::plane::WriteOutcome::Unknown
            ]
        );
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!Path::new(&d.path("listed-target-sentinel")).exists());
        assert!(!Path::new(&in_locked).exists());
    }
    #[tokio::test]
    async fn a_parent_that_differs_from_the_grant_answers_unavailable() {
        let d = Fixture::new();
        std::fs::create_dir(d.path("nested-parent")).unwrap();
        let path = d.path("nested-parent/grant-sentinel");
        let (end, reports) = acknowledged_end(
            checked_write(path.clone(), WriteCheck::Unread),
            create_grant(&d.path("grant-sentinel")),
        )
        .await;
        let end = end.unwrap();
        assert!(!end.applied && end.withheld, "{end:?}");
        assert!(
            matches!(
                &reports[..],
                [MutationReport::Finished {
                    next_index: 0,
                    outcome: ReportedFinish::PathChanged,
                    ..
                }]
            ),
            "{reports:?}"
        );
        assert_eq!(
            the_model_is_told(end),
            maknae_agent::plane::WriteOutcome::Unavailable
        );
        assert!(!Path::new(&path).exists());
    }
    async fn end_with(
        prepared: PreparedMutation,
        grant: MutationGrant,
        cap: usize,
        written_at: Instant,
        acknowledged: bool,
    ) -> (Result<WriteEnd, String>, Vec<String>) {
        end_acked(
            prepared,
            grant,
            cap,
            written_at,
            if acknowledged { Acks::All } else { Acks::None },
        )
        .await
    }
    #[derive(Clone, Copy)]
    enum Acks {
        All,
        None,
        BatchesOnly,
    }
    fn acknowledge_batches(mut server: tokio::io::DuplexStream) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok(bytes) = read_frame(&mut server, proto::ATTEMPT_RESPONSE_MAX).await {
                let MutationReport::Batch {
                    id,
                    first_index,
                    effects,
                } = proto::decode_mutation_report(&bytes).unwrap()
                else {
                    return;
                };
                let ack = proto::MutationAck {
                    id,
                    next_index: first_index + effects.len() as u32,
                };
                write_frame(&mut server, &proto::encode_mutation_ack(&ack).unwrap())
                    .await
                    .unwrap();
            }
        })
    }
    async fn end_acked(
        prepared: PreparedMutation,
        grant: MutationGrant,
        cap: usize,
        written_at: Instant,
        acks: Acks,
    ) -> (Result<WriteEnd, String>, Vec<String>) {
        let cfg = TransportConfig::default();
        let (mut client, server) = tokio::io::duplex(65536);
        let receiver = match acks {
            Acks::All => Some(acknowledge_all(server, proto::ATTEMPT_RESPONSE_MAX)),
            Acks::BatchesOnly => {
                drop(acknowledge_batches(server));
                None
            }
            Acks::None => {
                drop(server);
                None
            }
        };
        let mut lines = vec![];
        let result = run_attempt(
            prepared,
            grant,
            &mut client,
            &cfg,
            cap,
            written_at,
            &mut |l| lines.push(l),
        )
        .await
        .map(|a| WriteEnd {
            applied: a.success,
            stale: a.stale,
            withheld: a.withheld,
            version: a.version.map(|v| v.key()),
        });
        drop(client);
        if let Some(r) = receiver {
            r.await.unwrap();
        }
        (result, lines)
    }
    fn assert_withheld(site: &str, got: (Result<WriteEnd, String>, Vec<String>), path: &str) {
        let (end, lines) = got;
        let end =
            end.unwrap_or_else(|e| panic!("{site}: a pre-effect failure came back Err({e:?})"));
        assert!(
            !end.applied && !end.stale && end.withheld,
            "{site}: {end:?}"
        );
        assert_eq!(
            the_model_is_told(end),
            maknae_agent::plane::WriteOutcome::Unavailable,
            "{site}"
        );
        assert!(
            lines.iter().any(|l| l.ends_with("; nothing was written")),
            "{site}: {lines:?}"
        );
        assert!(!Path::new(path).exists(), "{site}");
    }
    async fn pre_effect(site: &str) {
        let d = Fixture::new();
        let path = d.path("pre-effect-sentinel");
        let prep = || checked_write(path.clone(), WriteCheck::Unread);
        let full = proto::ATTEMPT_REQUEST_MAX;
        let (prepared, grant, cap, written_at, acknowledged) = match site {
            "grant mismatch" => (
                prep(),
                create_grant(&d.path("other-leaf")),
                full,
                Instant::now(),
                true,
            ),
            "grant limits" => {
                let mut g = create_grant(&path);
                g.limits.max_effects = 0;
                (prep(), g, full, Instant::now(), true)
            }
            "expired before receipt" => (
                prep(),
                create_grant(&path),
                full,
                Instant::now() - Duration::from_secs(60),
                true,
            ),
            "frame limit" => (prep(), create_grant(&path), 1, Instant::now(), true),
            "content missing" => (
                prepare_checked(write(path.clone()), None, WriteCheck::Unread).unwrap(),
                create_grant(&path),
                full,
                Instant::now(),
                true,
            ),
            "directory verification" => {
                let file = d.path("a-file-not-a-directory");
                std::fs::write(&file, b"x").unwrap();
                let mut p = prep();
                p.fd = Some(std::fs::File::open(&file).unwrap().into());
                (p, create_grant(&path), full, Instant::now(), true)
            }
            "unacknowledged no-effect finish" => {
                let p = prep();
                std::fs::write(&path, b"collision").unwrap();
                (p, create_grant(&path), full, Instant::now(), false)
            }
            other => panic!("{other}"),
        };
        let got = end_with(prepared, grant, cap, written_at, acknowledged).await;
        if site == "unacknowledged no-effect finish" {
            assert_eq!(std::fs::read(&path).unwrap(), b"collision");
            std::fs::remove_file(&path).unwrap();
        }
        assert_withheld(site, got, &path);
    }
    #[tokio::test]
    async fn a_mkdir_refused_before_any_effect_says_nothing_was_changed() {
        let d = Fixture::new();
        let path = d.path("mkdir-pre-effect");
        let mut g = grant(MutationScope::Exact {
            path: path.clone(),
            effect: ReportedEffect::CreatedDirectory,
        });
        g.limits.max_depth = 0;
        let (end, lines) = end_with(
            prepare(mkdir(path.clone(), false), None).unwrap(),
            g,
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            true,
        )
        .await;
        let end = end.unwrap();
        assert!(!end.applied, "{end:?}");
        assert_eq!(
            lines,
            vec!["mutation not performed: invalid mutation grant limits; nothing was changed"]
        );
        assert!(!Path::new(&path).exists());
    }
    #[test]
    fn a_write_that_may_have_reached_the_file_stays_unknown_when_its_finish_ack_is_lost() {
        let write_at_failed = MutationFailure {
            state: EffectState::NoEffect,
            at: "/sentinel-617".into(),
            source: IoError::Io {
                path: "/sentinel-617".into(),
                kind: IoKind::PermissionDenied,
            },
            before_write: false,
        };
        let (stale, certified) = refused_replace(&write_at_failed, || true);
        assert_eq!((stale, certified), (false, false));
        assert_eq!(
            lost_finish(certified, stale),
            LostFinish::Unknown,
            "nothing reported is not nothing done"
        );
        assert_eq!(lost_finish(true, false), LostFinish::NoEffect);
        assert_eq!(lost_finish(false, true), LostFinish::Stale);
    }
    async fn reservation_stop(existing: bool) {
        let d = Fixture::new();
        let path = d.path("reservation-sentinel");
        if existing {
            std::fs::write(&path, b"kept").unwrap();
        }
        let prepared = checked_write(path.clone(), WriteCheck::Unchecked);
        let g = if existing {
            replace_grant(&path)
        } else {
            create_grant(&path)
        };
        let base_size =
            proto::encode_mutation_report(&finished(g.id, 0, ReportedFinish::LimitReached, None))
                .unwrap()
                .len();
        let (end, lines) = end_with(prepared, g, base_size, Instant::now(), true).await;
        let end = end.unwrap();
        assert!(!end.applied && end.withheld, "{end:?}");
        assert_eq!(
            the_model_is_told(end),
            maknae_agent::plane::WriteOutcome::Unavailable
        );
        assert!(
            lines.iter().any(|l| l.ends_with("; nothing was written")),
            "{lines:?}"
        );
        if existing {
            assert_eq!(std::fs::read(&path).unwrap(), b"kept");
        } else {
            assert!(!Path::new(&path).exists());
        }
    }
    #[tokio::test]
    async fn a_create_stopped_by_its_reservation_answers_unavailable() {
        reservation_stop(false).await;
    }
    #[tokio::test]
    async fn a_replace_stopped_by_its_reservation_answers_unavailable() {
        reservation_stop(true).await;
    }
    #[tokio::test]
    async fn an_effect_whose_finish_ack_is_lost_stays_unknown() {
        let d = Fixture::new();
        let paths = vec![d.path("lost-parent"), d.path("lost-parent/child")];
        let mut g = grant(MutationScope::Directories {
            paths: paths.clone(),
        });
        g.limits.max_effects = 1;
        let (end, _) = end_acked(
            prepare(mkdir(paths[1].clone(), true), None).unwrap(),
            g,
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            Acks::BatchesOnly,
        )
        .await;
        assert!(end.is_err(), "{end:?}");
        assert!(Path::new(&paths[0]).is_dir(), "the first effect landed");
    }
    #[tokio::test]
    async fn a_held_parent_that_is_not_the_granted_one_says_nothing_was_changed() {
        let d = Fixture::new();
        std::fs::create_dir(d.path("nested-parent")).unwrap();
        let path = d.path("nested-parent/grant-sentinel");
        let (end, lines) = end_with(
            checked_write(path.clone(), WriteCheck::Unread),
            create_grant(&d.path("grant-sentinel")),
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            true,
        )
        .await;
        assert!(end.unwrap().withheld);
        assert_eq!(
            lines,
            vec!["mutation not performed: PathChanged; nothing was changed"]
        );
    }
    #[tokio::test]
    async fn a_grant_that_does_not_match_answers_unavailable() {
        pre_effect("grant mismatch").await;
    }
    #[tokio::test]
    async fn invalid_grant_limits_answer_unavailable() {
        pre_effect("grant limits").await;
    }
    #[tokio::test]
    async fn a_grant_expired_on_receipt_answers_unavailable() {
        pre_effect("expired before receipt").await;
    }
    #[tokio::test]
    async fn a_frame_too_small_for_the_completion_answers_unavailable() {
        pre_effect("frame limit").await;
    }
    #[tokio::test]
    async fn a_write_without_content_answers_unavailable() {
        pre_effect("content missing").await;
    }
    #[tokio::test]
    async fn a_parent_that_fails_verification_answers_unavailable() {
        pre_effect("directory verification").await;
    }
    #[tokio::test]
    async fn an_unacknowledged_no_effect_finish_answers_unavailable() {
        pre_effect("unacknowledged no-effect finish").await;
    }
    #[tokio::test]
    async fn a_failure_after_the_first_effect_is_never_withheld() {
        let d = Fixture::new();
        let paths = vec![d.path("effect-parent"), d.path("effect-parent/child")];
        let (result, _) = end_with(
            prepare(mkdir(d.path("effect-parent/child"), true), None).unwrap(),
            grant(MutationScope::Directories { paths }),
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            false,
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        assert!(
            Path::new(&d.path("effect-parent")).exists(),
            "the first effect landed"
        );
    }
    #[tokio::test]
    async fn a_refused_unlink_whose_finish_ack_is_lost_stays_unknown() {
        let d = Fixture::new();
        let path = d.path("unlink-attempted-sentinel");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(d.path("unlink-attempted-sentinel/kept"), b"x").unwrap();
        let g = grant(MutationScope::Exact {
            path: path.clone(),
            effect: ReportedEffect::DeletedEntry,
        });
        let (end, _) = end_with(
            prepare(delete(path.clone(), false), None).unwrap(),
            g,
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            false,
        )
        .await;
        assert!(
            end.is_err(),
            "an attempted unlink is not certified: {end:?}"
        );
        assert!(Path::new(&d.path("unlink-attempted-sentinel/kept")).exists());
    }
    #[tokio::test]
    async fn a_held_parent_whose_finish_ack_is_lost_says_nothing_was_changed() {
        let d = Fixture::new();
        std::fs::create_dir(d.path("lost-nested-parent")).unwrap();
        let path = d.path("lost-nested-parent/grant-sentinel");
        let (end, lines) = end_with(
            checked_write(path.clone(), WriteCheck::Unread),
            create_grant(&d.path("grant-sentinel")),
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            false,
        )
        .await;
        assert!(end.unwrap().withheld);
        assert!(
            lines.len() == 1
                && lines[0].starts_with("mutation not performed: ")
                && lines[0].ends_with("; nothing was changed"),
            "{lines:?}"
        );
    }
    #[tokio::test]
    async fn a_stale_refusal_whose_finish_ack_is_lost_stays_stale() {
        let d = Fixture::new();
        let path = d.path("lost-stale-sentinel");
        std::fs::write(&path, b"readable").unwrap();
        let (end, _) = end_with(
            checked_write(path.clone(), WriteCheck::Read([9; 7])),
            replace_grant(&path),
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            false,
        )
        .await;
        let end = end.unwrap();
        assert!(!end.applied && end.stale && !end.withheld, "{end:?}");
        assert_eq!(
            the_model_is_told(end),
            maknae_agent::plane::WriteOutcome::Stale
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"readable");
    }
    async fn delete_stopped_after_an_attempt(acks: Acks) -> Result<WriteEnd, String> {
        let d = Fixture::new();
        let root = d.path("delete-attempted-root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(d.path("delete-attempted-root/only"), b"x").unwrap();
        let mut g = grant(MutationScope::RecursiveDelete { root: root.clone() });
        g.limits.max_effects = 1;
        let (end, _) = end_acked(
            prepare(delete(root.clone(), true), None).unwrap(),
            g,
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now(),
            acks,
        )
        .await;
        assert!(!Path::new(&d.path("delete-attempted-root/only")).exists());
        assert!(Path::new(&root).is_dir());
        end
    }
    #[tokio::test]
    async fn a_delete_stopped_after_an_attempted_unlink_is_never_withheld() {
        let end = delete_stopped_after_an_attempt(Acks::All).await.unwrap();
        assert!(!end.applied && !end.withheld, "{end:?}");
        let lost = delete_stopped_after_an_attempt(Acks::BatchesOnly).await;
        assert!(lost.is_err(), "{lost:?}");
    }
    #[test]
    fn prepare_checked_carries_the_check_into_the_prepared_mutation() {
        let d = Fixture::new();
        let path = d.path("prepared-check");
        for check in [
            WriteCheck::Unchecked,
            WriteCheck::Unread,
            WriteCheck::Read([3; 7]),
        ] {
            assert_eq!(checked_write(path.clone(), check).check, check);
        }
        assert_eq!(prepare_write(path).unwrap().check, WriteCheck::Unchecked);
    }
    #[test]
    fn a_session_new_delegates_its_cwd_as_a_directory_descriptor() {
        let d = Fixture::new();
        let cwd = d.path("work");
        std::fs::create_dir(&cwd).unwrap();
        let prepared = prepare_checked(
            proto::Verb::SessionNew {
                cwd: cwd.clone(),
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            },
            None,
            WriteCheck::Unchecked,
        )
        .unwrap();
        let fd = prepared.descriptor().unwrap().expect("a cwd descriptor");
        let stat = nix::sys::stat::fstat(&fd).unwrap();
        assert_eq!(
            stat.st_mode & nix::sys::stat::SFlag::S_IFMT.bits(),
            nix::sys::stat::SFlag::S_IFDIR.bits()
        );
        assert_eq!(prepared.preparation_error(), None);
        assert_eq!(
            prepared.request(),
            &proto::Verb::SessionNew {
                cwd: cwd.clone(),
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            }
        );

        let file = d.path("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let unarmed = prepare_checked(
            proto::Verb::SessionNew {
                cwd: file,
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            },
            None,
            WriteCheck::Unchecked,
        )
        .unwrap();
        assert!(unarmed.descriptor().unwrap().is_none());
        assert!(unarmed.preparation_error().is_some());

        assert!(prepare_checked(
            proto::Verb::SessionList { cursor: None },
            None,
            WriteCheck::Unchecked
        )
        .is_none());
    }
    #[test]
    fn the_check_maps_to_its_base() {
        let k = [1, 2, 3, 4, 5, 6, 7];
        assert_eq!(write_base(WriteCheck::Unchecked), maknae_io::WriteBase::Any);
        assert_eq!(write_base(WriteCheck::Unread), maknae_io::WriteBase::Unread);
        assert_eq!(
            write_base(WriteCheck::Read(k)),
            maknae_io::WriteBase::Version(maknae_io::FileVersion::from_key(k))
        );
    }
    #[tokio::test]
    async fn the_attempt_stop_line_goes_to_the_sink() {
        let d = Fixture::new();
        let path = d.path("exclusive-collision-sink");
        let prepared = prepare_write(path.clone()).unwrap();
        std::fs::write(&path, b"intervening owner bytes").unwrap();
        let (mut client, server) = tokio::io::duplex(65536);
        let receiver = acknowledge_all(server, proto::ATTEMPT_RESPONSE_MAX);
        let mut lines = vec![];
        let result = execute(
            prepared,
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            &mut client,
            &TransportConfig::default(),
            crate::send::WriteCompleted::for_test(Instant::now()),
            &mut |l| lines.push(l),
        )
        .await
        .map(|end| end.applied);
        drop(client);
        receiver.await.unwrap();
        assert_eq!(result, Ok(false));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("write not performed: "), "{lines:?}");
        assert!(lines[0].ends_with("; nothing was written"), "{lines:?}");
    }
    #[tokio::test]
    async fn exclusive_collision_preserves_intervening_sentinel() {
        let d = Fixture::new();
        let path = d.path("exclusive-collision-sentinel");
        let prepared = prepare_write(path.clone()).unwrap();
        std::fs::write(&path, b"intervening owner bytes").unwrap();
        let (result, reports) = acknowledged(
            prepared,
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert_eq!(std::fs::read(path).unwrap(), b"intervening owner bytes");
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::OsRefused,
                ..
            }]
        ));
    }
    #[tokio::test]
    async fn create_reports_effect_then_distinct_completion_and_preserves_bytes() {
        let d = Fixture::new();
        let path = d.path("created-content-sentinel");
        let (result, reports) = acknowledged(
            prepare_write(path.clone()).unwrap(),
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert_eq!(std::fs::read(path).unwrap(), b"new bytes");
        assert!(
            matches!(&reports[..], [MutationReport::Batch { first_index: 0, effects, .. }, MutationReport::Finished { next_index: 1, outcome: ReportedFinish::Success, .. }] if effects.len() == 1)
        );
    }
    #[tokio::test]
    async fn mkdir_parents_refuses_planted_symlink_and_accepts_real_existing_dir() {
        let d = Fixture::new();
        let outside = Fixture::new();
        let paths = vec![d.path("new-parent"), d.path("new-parent/child-sentinel")];
        let prepared = prepare(mkdir(paths[1].clone(), true), None).unwrap();
        std::os::unix::fs::symlink(&outside.0, &paths[0]).unwrap();
        let (result, _) = acknowledged(
            prepared,
            grant(MutationScope::Directories { paths }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert!(!outside.0.join("child-sentinel").exists());
        std::fs::create_dir(d.path("real-existing")).unwrap();
        let (result, reports) = acknowledged(
            prepare(mkdir(d.path("real-existing"), true), None).unwrap(),
            grant(MutationScope::Directories {
                paths: vec![d.path("real-existing")],
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::Success,
                ..
            }]
        ));
    }
    #[tokio::test]
    async fn recursive_delete_never_follows_symlink_and_root_is_last() {
        let d = Fixture::new();
        let outside = Fixture::new();
        let root = d.path("recursive-root");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(d.path("recursive-root/sub")).unwrap();
        std::fs::write(d.path("recursive-root/sub/inside"), b"inside").unwrap();
        std::fs::write(outside.path("outside-preserved-sentinel"), b"safe outside").unwrap();
        std::os::unix::fs::symlink(&outside.0, d.path("recursive-root/link")).unwrap();
        let (result, reports) = acknowledged(
            prepare(delete(root.clone(), true), None).unwrap(),
            grant(MutationScope::RecursiveDelete { root: root.clone() }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert!(!Path::new(&root).exists());
        assert_eq!(
            std::fs::read(outside.path("outside-preserved-sentinel")).unwrap(),
            b"safe outside"
        );
        let effects: Vec<_> = reports
            .iter()
            .filter_map(|r| match r {
                MutationReport::Batch { effects, .. } => Some(&effects[0].path),
                _ => None,
            })
            .collect();
        assert_eq!(effects.len(), 4);
        assert_eq!(effects.last(), Some(&&root));
    }
    #[tokio::test]
    async fn nonrecursive_nonempty_refusal_preserves_unique_sentinel() {
        let d = Fixture::new();
        let root = d.path("nonrecursive");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(d.path("nonrecursive/keep-sentinel"), b"keep").unwrap();
        let (result, reports) = acknowledged(
            prepare(delete(root.clone(), false), None).unwrap(),
            grant(MutationScope::Exact {
                path: root,
                effect: ReportedEffect::DeletedEntry,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert_eq!(
            std::fs::read(d.path("nonrecursive/keep-sentinel")).unwrap(),
            b"keep"
        );
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished { next_index: 0, .. }]
        ));
    }
    #[tokio::test]
    async fn tiny_frame_and_wrong_grant_have_no_effect() {
        let d = Fixture::new();
        let path = d.path("no-effect-sentinel");
        let (result, _) = acknowledged_with_cap(
            prepare_write(path.clone()).unwrap(),
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            1,
        )
        .await;
        assert_eq!(result, Ok(false), "refused before any effect");
        assert!(!Path::new(&path).exists());
        let outside = Fixture::new();
        let (result, _) = acknowledged(
            prepare_write(path.clone()).unwrap(),
            grant(MutationScope::Exact {
                path: outside.path("no-effect-sentinel"),
                effect: ReportedEffect::CreatedFile,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false), "refused before any effect");
        assert!(!Path::new(&path).exists());
        assert!(!outside.0.join("no-effect-sentinel").exists());
    }
    #[tokio::test]
    async fn missing_ack_prevents_next_batch_and_never_retries() {
        let d = Fixture::new();
        let paths = vec![
            d.path("ack-parent"),
            d.path("ack-parent/not-created-sentinel"),
        ];
        let prepared = prepare(mkdir(paths[1].clone(), true), None).unwrap();
        let (mut client, mut server) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move {
            execute(
                prepared,
                grant(MutationScope::Directories { paths }),
                &mut client,
                &TransportConfig::default(),
                crate::send::WriteCompleted::for_test(Instant::now()),
                &mut |_| {},
            )
            .await
        });
        let bytes = read_frame(&mut server, 65536).await.unwrap();
        assert!(matches!(
            proto::decode_mutation_report(&bytes).unwrap(),
            MutationReport::Batch { first_index: 0, .. }
        ));
        assert!(d.0.join("ack-parent").is_dir());
        assert!(!d.0.join("ack-parent/not-created-sentinel").exists());
        drop(server);
        assert!(task.await.unwrap().is_err());
        assert!(!d.0.join("ack-parent/not-created-sentinel").exists());
    }
    #[tokio::test]
    async fn reserved_frame_budget_and_effect_limit_stop_before_next_effect() {
        let d = Fixture::new();
        let path = d.path("long-report-sentinel");
        let g = grant(MutationScope::Exact {
            path: path.clone(),
            effect: ReportedEffect::CreatedFile,
        });
        let base_size =
            proto::encode_mutation_report(&finished(g.id, 0, ReportedFinish::LimitReached, None))
                .unwrap()
                .len();
        let (result, reports) =
            acknowledged_with_cap(prepare_write(path.clone()).unwrap(), g, base_size).await;
        assert_eq!(result, Ok(false));
        assert!(!Path::new(&path).exists());
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::LimitReached,
                ..
            }]
        ));
        let paths = vec![
            d.path("limit-parent"),
            d.path("limit-parent/untouched-sentinel"),
        ];
        let mut g = grant(MutationScope::Directories {
            paths: paths.clone(),
        });
        g.limits.max_effects = 1;
        let (result, reports) = acknowledged(
            prepare(mkdir(paths[1].clone(), true), None).unwrap(),
            g,
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert!(Path::new(&paths[0]).is_dir());
        assert!(!Path::new(&paths[1]).exists());
        assert!(matches!(
            &reports[..],
            [
                MutationReport::Batch { first_index: 0, .. },
                MutationReport::Finished {
                    next_index: 1,
                    outcome: ReportedFinish::LimitReached,
                    ..
                }
            ]
        ));
    }
    #[tokio::test]
    async fn wrong_ack_index_stops_without_creating_next_directory() {
        let d = Fixture::new();
        let paths = vec![
            d.path("wrong-ack-parent"),
            d.path("wrong-ack-parent/untouched-sentinel"),
        ];
        let prepared = prepare(mkdir(paths[1].clone(), true), None).unwrap();
        let g = grant(MutationScope::Directories { paths });
        let id = g.id;
        let (mut client, mut server) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move {
            execute(
                prepared,
                g,
                &mut client,
                &TransportConfig::default(),
                crate::send::WriteCompleted::for_test(Instant::now()),
                &mut |_| {},
            )
            .await
        });
        read_frame(&mut server, 65536).await.unwrap();
        write_frame(
            &mut server,
            &proto::encode_mutation_ack(&proto::MutationAck { id, next_index: 2 }).unwrap(),
        )
        .await
        .unwrap();
        assert!(task.await.unwrap().is_err());
        assert!(d.0.join("wrong-ack-parent").is_dir());
        assert!(!d.0.join("wrong-ack-parent/untouched-sentinel").exists());
    }
    #[tokio::test]
    async fn a_granted_delete_refused_before_the_unlink_is_withheld_and_a_refused_unlink_is_not() {
        let d = Fixture::new();
        let missing = d.path("missing-delete-sentinel");
        let full = d.path("full-delete-sentinel");
        std::fs::create_dir_all(format!("{full}/inside")).unwrap();
        for (path, recursive, withheld) in [
            (&missing, false, true),
            (&missing, true, true),
            (&full, false, false),
        ] {
            let scope = if recursive {
                MutationScope::RecursiveDelete { root: path.clone() }
            } else {
                MutationScope::Exact {
                    path: path.clone(),
                    effect: ReportedEffect::DeletedEntry,
                }
            };
            let (end, _) = acknowledged_end(
                prepare(delete(path.clone(), recursive), None).unwrap(),
                grant(scope),
            )
            .await;
            let end = end.unwrap();
            assert!(!end.applied, "{path}: {end:?}");
            assert_eq!(
                end.withheld, withheld,
                "{path} recursive {recursive}: {end:?}"
            );
            assert_eq!(
                the_model_is_told(end),
                if withheld {
                    maknae_agent::plane::WriteOutcome::Unavailable
                } else {
                    maknae_agent::plane::WriteOutcome::Unknown
                },
                "{path}"
            );
        }
        assert!(Path::new(&format!("{full}/inside")).is_dir());
    }
    #[test]
    fn a_mkdir_never_walks_past_a_name_that_is_there() {
        let d = Fixture::new();
        std::os::unix::fs::symlink(d.path("nowhere-sentinel"), d.path("dangling-sentinel"))
            .unwrap();
        std::fs::create_dir(d.path("present-sentinel")).unwrap();
        std::os::unix::fs::symlink(
            d.path("present-sentinel/nowhere"),
            d.path("present-sentinel/dangling"),
        )
        .unwrap();
        for asked in [
            "dangling-sentinel/child",
            "dangling-sentinel/a/b",
            "present-sentinel/dangling/child",
        ] {
            let p = prepare(mkdir(d.path(asked), true), None).unwrap();
            assert!(p.descriptor().unwrap().is_none(), "{asked} was armed");
            assert!(p.preparation_error().is_some(), "{asked}");
        }
        let p = prepare(mkdir(d.path("missing-sentinel/a/b"), true), None).unwrap();
        assert!(p.descriptor().unwrap().is_some());
        assert_eq!(p.components, ["missing-sentinel", "a", "b"]);
        assert!(!Path::new(&d.path("nowhere-sentinel")).exists());
    }

    #[tokio::test]
    async fn a_cited_delete_removes_nothing_its_subject_cannot_read() {
        use std::os::unix::fs::PermissionsExt;
        assert!(
            !nix::unistd::geteuid().is_root(),
            "running as root, which reads a 0000 file and voids the premise"
        );
        let d = Fixture::new();
        let locked = d.path("cited-locked-sentinel");
        let tree = d.path("cited-tree-sentinel");
        let empty = d.path("cited-empty-sentinel");
        std::fs::write(&locked, b"x").unwrap();
        std::fs::create_dir_all(format!("{tree}/inner")).unwrap();
        std::fs::write(format!("{tree}/readable"), b"x").unwrap();
        std::fs::write(format!("{tree}/inner/locked"), b"x").unwrap();
        std::fs::create_dir(&empty).unwrap();
        let mode = |p: &str, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        mode(&locked, 0o000);
        mode(&format!("{tree}/inner/locked"), 0o000);
        mode(&empty, 0o000);
        let cited = |path: &str, recursive| proto::Verb::FsDelete {
            path: path.to_string(),
            recursive,
            conversation: Some("conv-158".into()),
        };
        for (path, recursive) in [
            (&locked, false),
            (&tree, true),
            (&empty, false),
            (&empty, true),
        ] {
            let scope = if recursive {
                MutationScope::RecursiveDelete { root: path.clone() }
            } else {
                MutationScope::Exact {
                    path: path.clone(),
                    effect: ReportedEffect::DeletedEntry,
                }
            };
            let (end, reports) =
                acknowledged_end(prepare(cited(path, recursive), None).unwrap(), grant(scope))
                    .await;
            let end = end.unwrap();
            assert!(!end.applied && end.withheld, "{path}: {end:?}");
            assert!(
                reports
                    .iter()
                    .all(|r| !matches!(r, MutationReport::Batch { .. })),
                "{path}: nothing was deleted: {reports:?}"
            );
        }
        assert!(Path::new(&format!("{tree}/readable")).exists());
        assert!(Path::new(&empty).is_dir());
        mode(&format!("{tree}/inner/locked"), 0o600);
        mode(&empty, 0o700);
        let (end, _) = acknowledged_end(
            prepare(delete(locked.clone(), false), None).unwrap(),
            grant(MutationScope::Exact {
                path: locked.clone(),
                effect: ReportedEffect::DeletedEntry,
            }),
        )
        .await;
        assert!(
            end.unwrap().applied,
            "an uncited delete keeps today's semantics"
        );
        assert!(!Path::new(&locked).exists());
    }
    #[tokio::test]
    async fn recursive_removes_unreadable_empty_directory_without_enumeration() {
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        for mode in [0o300, 0o000] {
            let path = d.path(&format!("empty-mode-{mode}"));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let (result, _) = acknowledged(
                prepare(delete(path.clone(), true), None).unwrap(),
                grant(MutationScope::RecursiveDelete { root: path.clone() }),
                TransportConfig::default(),
            )
            .await;
            assert_eq!(result, Ok(true));
            assert!(!Path::new(&path).exists());
        }
    }
    #[tokio::test]
    async fn refusal_after_acknowledged_creation_reports_partial() {
        let d = Fixture::new();
        let paths = vec![
            d.path("partial-parent"),
            d.path("partial-parent/collision-sentinel"),
        ];
        let prepared = prepare(mkdir(paths[1].clone(), true), None).unwrap();
        let g = grant(MutationScope::Directories {
            paths: paths.clone(),
        });
        let (mut client, mut server) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move {
            execute(
                prepared,
                g,
                &mut client,
                &TransportConfig::default(),
                crate::send::WriteCompleted::for_test(Instant::now()),
                &mut |_| {},
            )
            .await
        });
        let bytes = read_frame(&mut server, 65536).await.unwrap();
        let MutationReport::Batch {
            id, first_index: 0, ..
        } = proto::decode_mutation_report(&bytes).unwrap()
        else {
            panic!("expected first creation report");
        };
        std::fs::write(&paths[1], b"intervening preserved").unwrap();
        let ack = proto::encode_mutation_ack(&proto::MutationAck { id, next_index: 1 }).unwrap();
        write_frame(&mut server, &ack).await.unwrap();
        let bytes = read_frame(&mut server, 65536).await.unwrap();
        let terminal = proto::decode_mutation_report(&bytes).unwrap();
        write_frame(&mut server, &ack).await.unwrap();
        assert_eq!(task.await.unwrap().map(|end| end.applied), Ok(false));
        assert_eq!(std::fs::read(&paths[1]).unwrap(), b"intervening preserved");
        assert!(matches!(
            terminal,
            MutationReport::Finished {
                next_index: 1,
                outcome: ReportedFinish::Partial,
                ..
            }
        ));
    }
    #[tokio::test]
    async fn unacknowledged_batch_expires_without_starting_another_effect() {
        let d = Fixture::new();
        let paths = vec![
            d.path("deadline-parent"),
            d.path("deadline-parent/untouched-sentinel"),
        ];
        let prepared = prepare(mkdir(paths[1].clone(), true), None).unwrap();
        let g = grant(MutationScope::Directories { paths });
        let (mut client, mut server) = tokio::io::duplex(65536);
        let cfg = TransportConfig {
            read_timeout_ms: 100,
            ..TransportConfig::default()
        };
        let task = tokio::spawn(async move {
            execute(
                prepared,
                g,
                &mut client,
                &cfg,
                crate::send::WriteCompleted::for_test(Instant::now()),
                &mut |_| {},
            )
            .await
        });
        read_frame(&mut server, 65536).await.unwrap();
        assert!(task.await.unwrap().unwrap_err().contains("timed out"));
        assert!(d.0.join("deadline-parent").is_dir());
        assert!(!d.0.join("deadline-parent/untouched-sentinel").exists());
    }
    #[tokio::test]
    async fn existing_write_and_wrong_action_never_accept_namespace_grant() {
        let d = Fixture::new();
        let path = d.path("existing-lane-sentinel");
        std::fs::write(&path, b"retained bytes").unwrap();
        let (result, _) = acknowledged(
            prepare_write(path.clone()).unwrap(),
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false), "refused before any effect");
        assert_eq!(std::fs::read(path).unwrap(), b"retained bytes");
        let path = d.path("wrong-action-sentinel");
        let (result, _) = acknowledged(
            prepare(mkdir(path.clone(), false), None).unwrap(),
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false), "refused before any effect");
        assert!(!Path::new(&path).exists());
    }
    #[tokio::test]
    async fn replace_reports_effect_then_completion_truncates_and_keeps_the_inode() {
        use std::os::unix::fs::MetadataExt;
        let d = Fixture::new();
        let path = d.path("replace-inode-sentinel");
        std::fs::write(&path, b"original longer bytes").unwrap();
        let inode = std::fs::metadata(&path).unwrap().ino();
        let g = grant(MutationScope::Exact {
            path: path.clone(),
            effect: ReportedEffect::ReplacedFile,
        });
        let id = g.id;
        let (result, reports) = acknowledged(
            prepare_write(path.clone()).unwrap(),
            g,
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert_eq!(std::fs::read(&path).unwrap(), b"new bytes");
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(
            reports,
            vec![
                MutationReport::Batch {
                    id,
                    first_index: 0,
                    effects: vec![EffectEntry {
                        path: path.clone(),
                        effect: ReportedEffect::ReplacedFile,
                        length: None,
                        range: None,
                        lines: None,
                    }],
                },
                MutationReport::Finished {
                    id,
                    next_index: 1,
                    outcome: ReportedFinish::Success,
                    stopped_at: None,
                },
            ]
        );
    }
    #[tokio::test]
    async fn renamed_target_after_prepare_reports_path_changed_and_writes_nothing() {
        let d = Fixture::new();
        let path = d.path("rename-sentinel");
        std::fs::write(&path, b"moved bytes").unwrap();
        let prepared = prepare_write(path.clone()).unwrap();
        std::fs::rename(&path, d.path("moved-sentinel")).unwrap();
        let (result, reports) = acknowledged(
            prepared,
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::ReplacedFile,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert_eq!(
            std::fs::read(d.path("moved-sentinel")).unwrap(),
            b"moved bytes"
        );
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::PathChanged,
                ..
            }]
        ));
    }
    #[test]
    fn object_grant_must_match_the_prepared_verb() {
        let d = Fixture::new();
        let path = d.path("replacement-grant-sentinel");
        std::fs::write(&path, b"kept").unwrap();
        let prepared = prepare_write(path.clone()).unwrap();
        for scope in [
            MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            },
            MutationScope::RecursiveDelete { root: path.clone() },
            MutationScope::Exact {
                path: "relative/leaf".into(),
                effect: ReportedEffect::ReplacedFile,
            },
        ] {
            assert!(grant_object(&prepared, &grant(scope)).is_err());
        }
        let valid = grant(MutationScope::Exact {
            path: path.clone(),
            effect: ReportedEffect::ReplacedFile,
        });
        let beneath_file = prepare_write(d.path("replacement-grant-sentinel/child")).unwrap();
        assert!(grant_object(&beneath_file, &valid).is_err());
        assert_eq!(grant_object(&prepared, &valid), Ok(PathBuf::from(&path)));
        let read_prepared = read(path.clone()).unwrap();
        assert!(grant_object(&read_prepared, &valid).is_err());
        let read_valid = read_grant(&path, 65536);
        assert!(grant_object(&prepared, &read_valid).is_err());
        assert_eq!(
            grant_object(&read_prepared, &read_valid),
            Ok(PathBuf::from(&path))
        );
        assert_eq!(std::fs::read(path).unwrap(), b"kept");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_preparation_needs_no_access_to_the_object() {
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        let path = d.path("no-access-sentinel");
        std::fs::write(&path, b"no access bytes").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let prepared = prepare_write(path.clone()).unwrap();
        assert!(prepared.descriptor().unwrap().is_some());
        assert_eq!(prepared.preparation_error(), None);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"no access bytes");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_read_preparation_needs_no_access_to_the_object() {
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        let path = d.path("read-no-access-sentinel");
        std::fs::write(&path, b"no access read bytes").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let prepared = read(path.clone()).unwrap();
        assert!(prepared.descriptor().unwrap().is_some());
        assert_eq!(prepared.preparation_error(), None);
    }
    #[test]
    fn malformed_preparation_and_mkdir_depth_are_refused_without_entries() {
        let d = Fixture::new();
        for suffix in ["", ".", "..", "bad\0name"] {
            let prepared = prepare_write(format!("{}/{suffix}", d.0.display())).unwrap();
            assert!(prepared.preparation_error().is_some());
            assert!(prepared.descriptor().unwrap().is_none());
        }
        std::fs::write(d.path("parent-file"), b"safe").unwrap();
        let prepared = prepare(mkdir(d.path("parent-file/child"), true), None).unwrap();
        assert!(prepared.preparation_error().is_some());
        let deep = format!("{}/{}leaf", d.0.display(), "absent/".repeat(128));
        let prepared = prepare(mkdir(deep, true), None).unwrap();
        assert!(prepared.preparation_error().unwrap().contains("depth"));
        assert!(!d.0.join("absent").exists());
        assert_eq!(std::fs::read(d.path("parent-file")).unwrap(), b"safe");
    }
    #[tokio::test]
    async fn mkdir_exact_and_nested_success_count_only_created_directories() {
        let d = Fixture::new();
        let path = d.path("exact-created-sentinel");
        let (result, reports) = acknowledged(
            prepare(mkdir(path.clone(), false), None).unwrap(),
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedDirectory,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert!(Path::new(&path).is_dir());
        assert!(
            matches!(&reports[..], [MutationReport::Batch { effects, .. }, MutationReport::Finished { next_index: 1, .. }] if effects[0].effect == ReportedEffect::CreatedDirectory)
        );
        let (result, reports) = acknowledged(
            prepare(mkdir(path.clone(), false), None).unwrap(),
            grant(MutationScope::Exact {
                path,
                effect: ReportedEffect::CreatedDirectory,
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::OsRefused,
                ..
            }]
        ));
        let paths = vec![d.path("nested"), d.path("nested/child")];
        let (result, reports) = acknowledged(
            prepare(mkdir(paths[1].clone(), true), None).unwrap(),
            grant(MutationScope::Directories {
                paths: paths.clone(),
            }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert!(Path::new(&paths[1]).is_dir());
        assert!(matches!(
            &reports[..],
            [
                MutationReport::Batch { first_index: 0, .. },
                MutationReport::Batch { first_index: 1, .. },
                MutationReport::Finished { next_index: 2, .. }
            ]
        ));
    }
    #[tokio::test]
    async fn malformed_scope_and_limits_cannot_create_the_prepared_leaf() {
        let d = Fixture::new();
        let path = d.path("grant-sentinel");
        let base = grant(MutationScope::Exact {
            path: path.clone(),
            effect: ReportedEffect::CreatedFile,
        });
        let mut grants = vec![];
        for (effects, depth, time) in [
            (0, 128, 5000),
            (4097, 128, 5000),
            (4096, 0, 5000),
            (4096, 129, 5000),
            (4096, 128, 0),
        ] {
            let mut g = base.clone();
            g.limits = proto::MutationLimits {
                max_effects: effects,
                max_depth: depth,
                deadline_ms: time,
                max_bytes: 0,
            };
            grants.push(g);
        }
        for path in [
            d.path("different-leaf"),
            "relative/grant-sentinel".into(),
            d.path(".."),
            d.path("malformed/../grant-sentinel"),
        ] {
            grants.push(grant(MutationScope::Exact {
                path,
                effect: ReportedEffect::CreatedFile,
            }));
        }
        for g in grants {
            let (result, reports) = acknowledged(
                prepare_write(path.clone()).unwrap(),
                g,
                TransportConfig::default(),
            )
            .await;
            assert_eq!(result, Ok(false), "refused before any effect");
            assert!(reports.is_empty());
            assert!(!Path::new(&path).exists());
        }
        std::fs::create_dir(d.path("nested-parent")).unwrap();
        let (result, _) = acknowledged(
            prepare_write(d.path("nested-parent/grant-sentinel")).unwrap(),
            base,
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false), "refused before any effect");
        assert!(!d.0.join("nested-parent/grant-sentinel").exists());
        let paths = vec![d.path("new-prefix"), d.path("wrong-prefix/last")];
        let (result, _) = acknowledged(
            prepare(mkdir(d.path("new-prefix/last"), true), None).unwrap(),
            grant(MutationScope::Directories { paths }),
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false), "refused before any effect");
        assert!(!d.0.join("new-prefix").exists());
    }
    #[tokio::test]
    async fn recursive_depth_and_unreadable_tree_stop_without_losing_entries() {
        use std::os::unix::fs::PermissionsExt;
        let d = Fixture::new();
        std::fs::create_dir_all(d.path("depth/a/b")).unwrap();
        std::fs::write(d.path("depth/a/b/sentinel"), b"safe").unwrap();
        let mut g = grant(MutationScope::RecursiveDelete {
            root: d.path("depth"),
        });
        g.limits.max_depth = 1;
        let (result, reports) = acknowledged(
            prepare(delete(d.path("depth"), true), None).unwrap(),
            g,
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert_eq!(
            std::fs::read(d.path("depth/a/b/sentinel")).unwrap(),
            b"safe"
        );
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::LimitReached,
                ..
            }]
        ));
        std::fs::set_permissions(d.path("depth"), std::fs::Permissions::from_mode(0o300)).unwrap();
        let (result, reports) = acknowledged(
            prepare(delete(d.path("depth"), true), None).unwrap(),
            grant(MutationScope::RecursiveDelete {
                root: d.path("depth"),
            }),
            TransportConfig::default(),
        )
        .await;
        std::fs::set_permissions(d.path("depth"), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, Ok(false));
        assert!(matches!(
            &reports[..],
            [MutationReport::Finished {
                next_index: 0,
                outcome: ReportedFinish::OsRefused,
                ..
            }]
        ));
        assert_eq!(
            std::fs::read(d.path("depth/a/b/sentinel")).unwrap(),
            b"safe"
        );
    }
    #[test]
    fn observed_failure_state_preserves_creation_claim_and_closed_reason() {
        for (state, outcome, changed) in [
            (EffectState::NoEffect, ReportedFinish::OsRefused, false),
            (EffectState::Applied, ReportedFinish::Partial, true),
            (EffectState::Partial, ReportedFinish::Partial, true),
            (
                EffectState::DurabilityUnknown,
                ReportedFinish::DurabilityUnknown,
                true,
            ),
        ] {
            let path = "/creation-state-sentinel".to_string();
            let step = error_step(
                MutationFailure {
                    state,
                    before_write: false,
                    at: path.clone().into(),
                    source: IoError::Io {
                        path: path.clone().into(),
                        kind: IoKind::PermissionDenied,
                    },
                },
                ReportedEffect::CreatedFile,
                path.clone(),
            );
            assert_eq!(step.finish, Some((outcome, Some(path.clone()))));
            assert_eq!(
                step.effect,
                changed.then_some(EffectEntry {
                    path,
                    effect: ReportedEffect::CreatedFile,
                    length: None,
                    range: None,
                    lines: None,
                })
            );
        }
        assert_eq!(
            io_finish(&IoError::NonUtf8Component {
                path: "/name".into()
            }),
            ReportedFinish::UnsupportedName
        );
        assert_eq!(
            io_finish(&IoError::MutationPathChanged {
                path: "/moved".into()
            }),
            ReportedFinish::PathChanged
        );
    }
    #[test]
    fn path_component_and_encoding_boundaries_are_exact() {
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert!(!normal(name), "{name:?}");
        }
        for name in ["plain", ".hidden", "two words", "é"] {
            assert!(normal(name), "{name:?}");
        }
        assert!(normal(&"a".repeat(4096)));
        assert!(!normal(&"a".repeat(4097)));
        assert!(split(&"a".repeat(4096)).is_ok());
        assert!(split(&"a".repeat(4097)).is_err());
        // The whole path has its own budget even when the final leaf is short.
        assert!(split(&format!("/{}leaf", "a/".repeat(2048))).is_err());
        assert!(split("/nul\0parent/leaf").is_err());
        assert_eq!(
            split("relative-leaf").unwrap(),
            (PathBuf::from("."), "relative-leaf".into())
        );
        assert_eq!(
            split("/parent/leaf").unwrap(),
            (PathBuf::from("/parent"), "leaf".into())
        );
        assert!(split("/parent/leaf/").is_err());
    }
    #[tokio::test]
    async fn malformed_ack_wrong_session_and_outbound_frame_cap_are_errors() {
        let g = grant(MutationScope::RecursiveDelete {
            root: "/report-only".into(),
        });
        let message = finished(g.id, 0, ReportedFinish::OsRefused, None);
        let bad_ack = proto::MutationAck {
            id: proto::MutationId {
                session_id: g.id.session_id + 1,
                intent_seq: g.id.intent_seq,
            },
            next_index: 0,
        };
        for bytes in [vec![0xff], proto::encode_mutation_ack(&bad_ack).unwrap()] {
            let (mut client, mut server) = tokio::io::duplex(65536);
            let peer = tokio::spawn(async move {
                read_frame(&mut server, 65536).await.unwrap();
                write_frame(&mut server, &bytes).await.unwrap();
            });
            assert!(report(
                &mut client,
                proto::ATTEMPT_REQUEST_MAX,
                Instant::now() + Duration::from_secs(1),
                message.clone(),
                g.id,
                0
            )
            .await
            .is_err());
            peer.await.unwrap();
        }
        let (mut client, mut server) = tokio::io::duplex(65536);
        let peer = tokio::spawn(async move {
            read_frame(&mut server, 65536).await.unwrap();
            proto::write_frame(&mut server, proto::FrameClass::Control, b"")
                .await
                .unwrap();
        });
        assert!(report(
            &mut client,
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now() + Duration::from_secs(1),
            message.clone(),
            g.id,
            0
        )
        .await
        .unwrap_err()
        .contains("frame class unexpected"));
        peer.await.unwrap();
        let (mut client, server) = tokio::io::duplex(65536);
        assert!(report(
            &mut client,
            1,
            Instant::now() + Duration::from_secs(1),
            message.clone(),
            g.id,
            0
        )
        .await
        .unwrap_err()
        .contains("frame limit"));
        drop(server);
        assert!(report(
            &mut client,
            proto::ATTEMPT_REQUEST_MAX,
            Instant::now() + Duration::from_secs(1),
            message,
            g.id,
            0
        )
        .await
        .is_err());
    }
    #[test]
    fn grant_validation_rejects_relative_scope_and_wrong_prefix_count() {
        let d = Fixture::new();
        let prepared = prepare_write(d.path("leaf")).unwrap();
        assert!(grant_parent(
            &prepared,
            &grant(MutationScope::Exact {
                path: "relative/leaf".into(),
                effect: ReportedEffect::CreatedFile
            })
        )
        .is_err());
        let prepared = prepare(mkdir(d.path("new/child"), true), None).unwrap();
        for paths in [
            vec![],
            vec![d.path("new")],
            vec![
                d.path("new"),
                d.path("new/child"),
                d.path("new/child/unrequested"),
            ],
        ] {
            assert!(grant_parent(&prepared, &grant(MutationScope::Directories { paths })).is_err());
        }
        let g = grant(MutationScope::Directories {
            paths: vec![d.path("new"), d.path("new/child")],
        });
        assert_eq!(grant_parent(&prepared, &g).unwrap(), d.0);
    }
    fn budget_worker() -> Worker {
        Worker {
            work: Work::Done,
            grant: grant(MutationScope::RecursiveDelete {
                root: "/budget".into(),
            }),
            deadline: Instant::now() + Duration::from_secs(5),
            frame_cap: 65536,
            next_index: 0,
            seen: HashSet::new(),
            content: None,
            page: None,
            stale: false,
            withheld: false,
            attempted: false,
            diverted: false,
            version: None,
        }
    }
    #[test]
    fn effect_reservation_enforces_exact_path_depth_count_and_time_boundaries() {
        let mut w = budget_worker();
        let at_limit = format!("/{}", "x".repeat(4095));
        let beyond_limit = format!("/{}", "x".repeat(4096));
        assert_eq!(
            w.reserve(Path::new(&at_limit), ReportedEffect::DeletedEntry, 0)
                .ok(),
            Some(at_limit)
        );
        assert!(w
            .reserve(Path::new(&beyond_limit), ReportedEffect::DeletedEntry, 0)
            .is_err());
        assert!(w
            .reserve(
                Path::new("/budget/child"),
                ReportedEffect::DeletedEntry,
                128
            )
            .is_ok());
        assert!(w
            .reserve(
                Path::new("/budget/child"),
                ReportedEffect::DeletedEntry,
                129
            )
            .is_err());
        w.next_index = 4095;
        assert!(w
            .reserve(Path::new("/budget/child"), ReportedEffect::DeletedEntry, 1)
            .is_ok());
        w.next_index = 4096;
        assert!(w
            .reserve(Path::new("/budget/child"), ReportedEffect::DeletedEntry, 1)
            .is_err());
        w.next_index = 0;
        w.seen.insert("/budget/duplicate".into());
        let error = w
            .reserve(
                Path::new("/budget/duplicate"),
                ReportedEffect::DeletedEntry,
                1,
            )
            .err()
            .unwrap();
        assert_eq!(
            error.finish,
            Some((
                ReportedFinish::PathChanged,
                Some("/budget/duplicate".into())
            ))
        );
        w.deadline = Instant::now() - Duration::from_millis(1);
        assert!(w
            .reserve(Path::new("/budget/child"), ReportedEffect::DeletedEntry, 1)
            .is_err());
    }
    #[test]
    fn effect_reservation_accounts_for_terminal_counter_growth() {
        let mut w = budget_worker();
        w.next_index = 23;
        let path = "/budget/terminal-growth";
        let prior = proto::encode_mutation_report(&finished(
            w.grant.id,
            23,
            ReportedFinish::DurabilityUnknown,
            Some(path.into()),
        ))
        .unwrap()
        .len();
        let next = proto::encode_mutation_report(&finished(
            w.grant.id,
            24,
            ReportedFinish::DurabilityUnknown,
            Some(path.into()),
        ))
        .unwrap()
        .len();
        let effect = proto::encode_mutation_report(&batch(
            w.grant.id,
            23,
            EffectEntry {
                path: path.into(),
                effect: ReportedEffect::DeletedEntry,
                length: None,
                range: None,
                lines: None,
            },
        ))
        .unwrap()
        .len();
        assert_eq!(next, prior + 1);
        assert!(effect <= prior, "effect={effect} prior={prior}");
        w.frame_cap = prior;
        assert!(w
            .reserve(Path::new(path), ReportedEffect::DeletedEntry, 1)
            .is_err());
        w.frame_cap = next;
        assert!(w
            .reserve(Path::new(path), ReportedEffect::DeletedEntry, 1)
            .is_ok());
    }
    #[tokio::test]
    async fn mkdir_depth_limit_allows_boundary_then_stops_before_next_prefix() {
        let d = Fixture::new();
        let paths = vec![d.path("depth-prefix"), d.path("depth-prefix/child")];
        let mut g = grant(MutationScope::Directories {
            paths: paths.clone(),
        });
        g.limits.max_depth = 1;
        let (result, reports) = acknowledged(
            prepare(mkdir(paths[1].clone(), true), None).unwrap(),
            g,
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(false));
        assert!(Path::new(&paths[0]).is_dir());
        assert!(!Path::new(&paths[1]).exists());
        assert!(matches!(
            &reports[..],
            [
                MutationReport::Batch { first_index: 0, .. },
                MutationReport::Finished {
                    next_index: 1,
                    outcome: ReportedFinish::LimitReached,
                    ..
                }
            ]
        ));
        let paths = vec![d.path("boundary"), d.path("boundary/child")];
        let mut g = grant(MutationScope::Directories {
            paths: paths.clone(),
        });
        g.limits.max_depth = 2;
        let (result, _) = acknowledged(
            prepare(mkdir(paths[1].clone(), true), None).unwrap(),
            g,
            TransportConfig::default(),
        )
        .await;
        assert_eq!(result, Ok(true));
        assert!(Path::new(&paths[1]).is_dir());
    }
    #[tokio::test]
    async fn delayed_grant_cannot_restart_expired_request_window() {
        let d = Fixture::new();
        let path = d.path("delayed-grant-untouched-sentinel");
        let prepared = prepare_write(path.clone()).unwrap();
        let cfg = TransportConfig {
            read_timeout_ms: 1000,
            ..TransportConfig::default()
        };
        let started = Instant::now() - Duration::from_secs(2);
        let (result, reports) = acknowledged_from(
            prepared,
            grant(MutationScope::Exact {
                path: path.clone(),
                effect: ReportedEffect::CreatedFile,
            }),
            cfg,
            started,
        )
        .await;
        assert!(
            !Path::new(&path).exists(),
            "expired request must not create the prepared sentinel"
        );
        assert!(result.is_err() || result == Ok(false));
        assert!(reports
            .iter()
            .all(|report| !matches!(report, MutationReport::Batch { .. })));
    }
    #[tokio::test]
    async fn acknowledgment_does_not_extend_original_request_window() {
        let d = Fixture::new();
        let paths = vec![
            d.path("elapsed-parent"),
            d.path("elapsed-parent/untouched-sentinel"),
        ];
        let prepared = prepare(mkdir(paths[1].clone(), true), None).unwrap();
        let g = grant(MutationScope::Directories { paths });
        let cfg = TransportConfig {
            read_timeout_ms: 1000,
            ..TransportConfig::default()
        };
        let started = Instant::now() - Duration::from_millis(400);
        let (mut client, mut server) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move {
            execute(
                prepared,
                g,
                &mut client,
                &cfg,
                crate::send::WriteCompleted::for_test(started),
                &mut |_| {},
            )
            .await
        });
        let bytes = read_frame(&mut server, 65536).await.unwrap();
        let MutationReport::Batch {
            id, first_index: 0, ..
        } = proto::decode_mutation_report(&bytes).unwrap()
        else {
            panic!("expected first directory effect");
        };
        tokio::time::sleep(Duration::from_millis(700)).await;
        let ack = proto::encode_mutation_ack(&proto::MutationAck { id, next_index: 1 }).unwrap();
        let _ = write_frame(&mut server, &ack).await;
        assert!(task.await.unwrap().is_err());
        assert!(d.0.join("elapsed-parent").is_dir());
        assert!(!d.0.join("elapsed-parent/untouched-sentinel").exists());
    }
    #[test]
    fn io_deadline_refusal_is_reported_as_limit_with_no_invented_effect() {
        let path = "/deadline-state-sentinel".to_string();
        let step = error_step(
            MutationFailure {
                state: EffectState::NoEffect,
                before_write: false,
                at: path.clone().into(),
                source: IoError::DeadlineElapsed {
                    path: path.clone().into(),
                },
            },
            ReportedEffect::CreatedFile,
            path.clone(),
        );
        assert_eq!(
            step.finish,
            Some((ReportedFinish::LimitReached, Some(path)))
        );
        assert_eq!(step.effect, None);
    }
}
