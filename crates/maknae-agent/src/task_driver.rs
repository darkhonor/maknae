//! The agent's task driver (#629): claims kernel-signed tasks, works each through
//! the loop inside its tasker's partition, and ends every one with a report or with
//! the kernel's own answer that the task is no longer this agent's to report.
//! Pure: every effect goes through [`TaskPlane`] and [`Clock`].
use crate::budget::ContextBudget;
use crate::drive::{Budget, LoopEvent, StepControl, StepHook, StopReason};
use crate::hints::Forge;
use crate::plane::{Plane, PlaneError, WriteOutcome};
use crate::session::{first, Ended, Session};
use crate::stops::{stops, Claiming, Stops, StopsSender, Working};
use crate::task::{BeatAnswer, ClaimAnswer, ReportOutcome, TaskerFail};
use crate::transcript::Transcript;
use maknae_proto::desired::{ResourceKind, TaskRun};
use maknae_proto::{
    Ask, Binding, BindingRequest, Bytes, ConversationId, SecretText, SignedAddendum, SignedTask,
    TaskAddendum, TaskCursor, TaskDelivery, TaskId, TaskRef, TaskReportPage, TaskState, TaskView,
};
use std::collections::VecDeque;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const POLL_EVERY: Duration = Duration::from_secs(5);

/// The kernel's cap on one owner's active conversations: no more can be open to close.
pub const UNCLOSED_MAX: usize = 32;

/// The refusals a close is given before it is dropped: the kernel refuses a close of a
/// conversation that changed since it was read, or under a stop, as it refuses one it denies.
pub const CLOSE_REFUSALS_MAX: u8 = 3;
/// The kernel's `CLAIM_LEASE`.
pub const CLAIM_LEASE: Duration = Duration::from_secs(15 * 60);
/// A third of the kernel's `CLAIM_LEASE`.
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(5 * 60);
/// The kernel's `CLAIM_LEASE + TASK_SWEEP_EVERY + 30 s`.
pub const UNDECODABLE_WAIT: Duration = Duration::from_secs(990);
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);

pub const RESTARTED: &str = "stopped: agent restarted";
pub const TOO_LARGE: &str = "report too large";
pub const REPORT_REFUSED: &str = "report refused";
/// Resumes after a lost connection, per task, before it is reported `stopped: transport`.
pub const MAX_RESUMES: u32 = 3;
pub const PARTITION_UNAVAILABLE: &str = "partition-unavailable";
pub const PERSONA_UNAVAILABLE: &str = "persona-unavailable";
pub const SESSION_UNAVAILABLE: &str = "session-unavailable";

/// Total over `maknae_vault::task_sig::TaskSignatureError`; the mapping is
/// `maknae_loop::task::verify_class`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyClass {
    Agent,
    Task,
    Algorithm,
    NotKernel,
    Key,
    Signature,
    Encoding,
}

impl VerifyClass {
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyClass::Agent => "agent",
            VerifyClass::Task => "task",
            VerifyClass::Algorithm => "algorithm",
            VerifyClass::NotKernel => "not-kernel",
            VerifyClass::Key => "key",
            VerifyClass::Signature => "signature",
            VerifyClass::Encoding => "encoding",
        }
    }
}

/// The fixed refusal report. The task's own text is never echoed.
pub fn refusal_report(class: VerifyClass) -> String {
    format!(
        "refused: this task's kernel signature did not verify ({})",
        class.as_str()
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// `TaskDelivery.signed` is not a `SignedTask`: there is no id to cite.
    Undecodable,
    Failed {
        task: TaskId,
        class: VerifyClass,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaAt<'a> {
    /// `/etc/maknae/agents/<id>/persona.md`.
    Etc,
    /// `<home>/persona.md`.
    Home,
    /// `<home>/<partition>/persona.md`, for the task being started only.
    Partition(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaMode {
    Admin,
    Own,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Answered,
    Unverified(VerifyClass),
    Undecodable,
    /// The class of a fixed, content-free `stopped:` report.
    Stopped(&'static str),
    Held,
    Gone,
    /// A stop covered the task: its step is cut, or it was never started, and nothing is
    /// reported.
    Cut(ResourceKind),
    Restarted,
    Shutdown,
    /// No report can be delivered: the fixed report is too large, or was refused or lost while the task is still `Working`, or the renewal budget ran out. Left to lapse, as `Undecodable` is; its conversation is closed before the next claim.
    Unsendable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverEvent {
    Ended {
        task: Option<TaskId>,
        ending: Ending,
    },
    Loop(LoopEvent),
    CloseFailed(PlaneError),
    /// The addendum was not taken; the task keeps the bindings it had.
    AddendumRefused {
        task: TaskId,
        class: VerifyClass,
    },
}

pub trait Clock {
    /// Monotonic.
    fn now(&self) -> Duration;
    fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send;
}

/// Claims and heartbeats are never cited; every other request carries the cite.
pub trait TaskPlane: Plane {
    fn claim(&mut self) -> impl Future<Output = Result<ClaimAnswer, String>> + Send;
    fn heartbeat(&mut self, seen: u32) -> impl Future<Output = Result<BeatAnswer, String>> + Send;
    /// `seen` is the follow-ups the report answers; the kernel refuses it while more exist.
    fn report(
        &mut self,
        text: SecretText,
        seen: Option<u32>,
    ) -> impl Future<Output = Result<ReportOutcome, String>> + Send;
    fn cite(&mut self, task: Option<TaskId>);
    /// Creates mode 0700. An existing directory is `Applied`.
    fn make_partition_dir(&mut self, path: &str) -> impl Future<Output = WriteOutcome> + Send;
    /// A delivered report, stored as Maknae's own write rather than the model's tool call.
    fn store_report(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
    ) -> impl Future<Output = WriteOutcome> + Send;
    fn verify(&mut self, signed: &Bytes) -> Result<SignedTask, Unverified>;
    /// An addendum verifies only for `task`, the one held.
    fn verify_addendum(
        &mut self,
        task: &TaskId,
        signed: &Bytes,
    ) -> Result<SignedAddendum, VerifyClass>;
    /// Cited: a home or partition persona is read as the task's own request.
    fn persona(
        &mut self,
        at: PersonaAt<'_>,
    ) -> impl Future<Output = Result<Option<SecretText>, String>> + Send;
    fn note(&mut self, _event: DriverEvent) {}
    /// The `git` forges of the held catalog; `None` while no catalog is held.
    fn forges(&self) -> Option<Vec<Forge>>;
    /// Cited: a task for `agent` under the cited task.
    fn submit(
        &mut self,
        agent: &str,
        prompt: SecretText,
        bindings: Vec<BindingRequest>,
    ) -> impl Future<Output = Result<TaskView, TaskerFail>> + Send;
    fn sub_status(
        &mut self,
        task: &TaskRef,
    ) -> impl Future<Output = Result<TaskView, TaskerFail>> + Send;
    /// `task`'s entry alone; `after` acknowledges it alone.
    fn collect_one(
        &mut self,
        agent: &str,
        task: &TaskRef,
        after: Option<TaskCursor>,
    ) -> impl Future<Output = Result<TaskReportPage, TaskerFail>> + Send;
    /// Best effort: stops a working sub-task, or drops a queued one.
    fn end_sub(&mut self, task: &TaskRef, queued: bool) -> impl Future<Output = ()> + Send;
}

#[derive(Debug, Clone)]
pub struct DriverConfig {
    /// The agent's home: absolute, canonical, no trailing `/`.
    pub home: String,
    pub persona: PersonaMode,
    pub budget: Budget,
    pub context: ContextBudget,
}

#[derive(Clone)]
pub struct ShutdownHandle(Arc<AtomicBool>);

impl ShutdownHandle {
    pub fn shut_down(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// The held task's bindings, then its latest addendum's.
struct Bound {
    all: Vec<Binding>,
    own: usize,
    seq: u32,
    /// The heartbeat cursor that last handed a refused addendum, so the kernel hands it again.
    refused_at: Option<u32>,
}

impl Bound {
    fn of(own: Vec<Binding>) -> Self {
        Bound {
            own: own.len(),
            all: own,
            seq: 0,
            refused_at: None,
        }
    }

    fn cursor(&self, seen: u32) -> u32 {
        self.refused_at.map_or(seen, |at| seen.min(at))
    }

    fn take(&mut self, added: &TaskAddendum) {
        if added.seq() <= self.seq {
            return;
        }
        self.all.truncate(self.own);
        self.all.extend_from_slice(added.bindings());
        self.seq = added.seq();
    }
}

#[derive(Default)]
struct News {
    addendum: Option<Bytes>,
    from: u32,
    items: Vec<SecretText>,
}

fn take_addendum<P: TaskPlane>(plane: &mut P, id: TaskId, bound: &mut Bound, news: &mut News) {
    let Some(signed) = news.addendum.take() else {
        return;
    };
    match plane.verify_addendum(&id, &signed) {
        Ok(added) => {
            bound.take(&added.addendum);
            bound.refused_at = None;
        }
        Err(class) => {
            bound.refused_at = Some(bound.cursor(news.from));
            plane.note(DriverEvent::AddendumRefused { task: id, class });
        }
    }
}

/// A step of a task's start, or the stop that cut it before the step's request.
enum Prepared<T> {
    Done(T),
    Cut(ResourceKind),
}

struct Held {
    id: TaskId,
    run: TaskRun,
    session: Session,
    /// The partition, where `task_agent` stores a report.
    cwd: String,
    bindings: Bound,
    seen: u32,
    last_beat: Duration,
    answer: Option<Zeroizing<String>>,
    resumes: u32,
}

/// The renewal budget: a run of lease-renewing requests (a claim, a heartbeat, a
/// report) with no progress lasts at most `CLAIM_LEASE`. Progress is a claim or
/// heartbeat answered, a report acknowledged, or a model step completed.
#[derive(Debug, Default)]
struct Renewal {
    since: Option<Duration>,
}

impl Renewal {
    fn progressed(&mut self) {
        self.since = None;
    }

    /// `sent` is when the request went out; true once the run has lasted `CLAIM_LEASE`.
    fn unanswered(&mut self, sent: Duration, now: Duration) -> bool {
        let since = *self.since.get_or_insert(sent);
        now.saturating_sub(since) >= CLAIM_LEASE
    }
}

enum Beat {
    /// The task is still `Working`; what is not yet seen, possibly nothing.
    More(News),
    Held,
    Gone,
    Refused,
    Lost,
}

fn read_beat(answer: Result<BeatAnswer, String>, seen: &mut u32) -> Beat {
    match answer {
        Ok(BeatAnswer::FollowUps {
            from,
            items,
            addendum,
            ..
        }) => {
            let skip = seen.saturating_sub(from) as usize;
            let end = from.saturating_add(u32::try_from(items.len()).unwrap_or(u32::MAX));
            *seen = (*seen).max(end);
            Beat::More(News {
                addendum,
                from,
                items: items.into_iter().skip(skip).collect(),
            })
        }
        Ok(BeatAnswer::State(view)) => match view.state {
            TaskState::Working => Beat::More(News::default()),
            TaskState::Held => Beat::Held,
            TaskState::Queued | TaskState::Reported | TaskState::Closed => Beat::Gone,
        },
        Ok(BeatAnswer::Idle) => Beat::Gone,
        Ok(BeatAnswer::Refused(_)) => Beat::Refused,
        Err(_) => Beat::Lost,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookEnd {
    Held,
    Gone,
}

struct TaskHook<'a> {
    id: TaskId,
    shutdown: &'a AtomicBool,
    seen: &'a mut u32,
    last_beat: &'a mut Duration,
    renewal: &'a mut Renewal,
    end: Option<HookEnd>,
}

/// The driver's plane as its loop sees it: `task_agent` waits on the driver's clock
/// and ends with its shutdown flag.
struct Tool<'a, P, C> {
    plane: &'a mut P,
    clock: &'a mut C,
    shutdown: &'a AtomicBool,
    cwd: &'a str,
    bindings: &'a mut Bound,
}

impl<P: TaskPlane + Send, C: Clock + Send + Sync> Plane for Tool<'_, P, C> {
    async fn open(
        &mut self,
        cwd: &Path,
        scope: &crate::plane::OpenScope,
    ) -> Result<crate::plane::Opened, PlaneError> {
        self.plane.open(cwd, scope).await
    }
    async fn close(
        &mut self,
        conversation: &maknae_proto::ConversationId,
    ) -> Result<maknae_proto::ConversationView, PlaneError> {
        self.plane.close(conversation).await
    }
    async fn prompt(
        &mut self,
        conversation: &str,
        turns: &[maknae_proto::Turn],
    ) -> Result<maknae_proto::PromptReply, PlaneError> {
        self.plane.prompt(conversation, turns).await
    }
    async fn read(
        &mut self,
        conversation: &str,
        path: &str,
        page: maknae_proto::PageRequest,
    ) -> crate::plane::ReadOutcome {
        self.plane.read(conversation, path, page).await
    }
    async fn write(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
        basis: crate::plane::ReadBasis,
    ) -> WriteOutcome {
        self.plane.write(conversation, path, content, basis).await
    }
    async fn list(
        &mut self,
        conversation: &str,
        path: &str,
        after: Option<&str>,
    ) -> crate::plane::ListOutcome {
        self.plane.list(conversation, path, after).await
    }
    async fn stat(&mut self, conversation: &str, path: &str) -> crate::plane::StatOutcome {
        self.plane.stat(conversation, path).await
    }
    async fn mkdir(&mut self, conversation: &str, path: &str) -> crate::plane::MkdirOutcome {
        self.plane.mkdir(conversation, path).await
    }
    async fn delete(
        &mut self,
        conversation: &str,
        path: &str,
        recursive: bool,
    ) -> crate::plane::DeleteOutcome {
        self.plane.delete(conversation, path, recursive).await
    }
    async fn is_configured(&mut self, entry: &str) -> bool {
        self.plane.is_configured(entry).await
    }
    async fn configured(
        &mut self,
        conversation: &str,
        _cwd: Option<&Path>,
        stop: &AtomicBool,
        call: crate::call::ConfiguredCall,
    ) -> crate::plane::ConfiguredOutcome {
        self.plane
            .configured(conversation, Some(Path::new(self.cwd)), stop, call)
            .await
    }
    async fn tool_forms(
        &mut self,
        conversation: &str,
        entry: Option<&str>,
    ) -> crate::plane::ToolFormsOutcome {
        self.plane.tool_forms(conversation, entry).await
    }
    async fn web_fetch(
        &mut self,
        conversation: &str,
        url: &str,
        stop: &AtomicBool,
    ) -> crate::plane::WebOutcome {
        self.plane.web_fetch(conversation, url, stop).await
    }
    async fn web_search(
        &mut self,
        conversation: &str,
        query: &str,
        stop: &AtomicBool,
    ) -> crate::plane::WebOutcome {
        self.plane.web_search(conversation, query, stop).await
    }
    fn take_diagnostics(&mut self) -> Vec<String> {
        self.plane.take_diagnostics()
    }
    async fn task_agent(
        &mut self,
        conversation: &str,
        agent: &str,
        prompt: SecretText,
    ) -> crate::plane::TaskAgentOutcome {
        let wait = crate::task_agent::Wait {
            clock: &mut *self.clock,
            shutdown: self.shutdown,
        };
        crate::task_agent::run(
            &mut *self.plane,
            wait,
            self.cwd,
            &self.bindings.all,
            conversation,
            agent,
            prompt,
        )
        .await
    }
}

impl<P: TaskPlane + Send, C: Clock + Send + Sync> StepHook<Tool<'_, P, C>> for TaskHook<'_> {
    async fn after_step(
        &mut self,
        tool: &mut Tool<'_, P, C>,
        transcript: &mut Transcript,
    ) -> StepControl {
        self.renewal.progressed();
        if self.shutdown.load(Ordering::Acquire) {
            return StepControl::Stop;
        }
        let now = tool.clock.now();
        if now.saturating_sub(*self.last_beat) < HEARTBEAT_EVERY {
            return StepControl::Continue;
        }
        let answer = tool.plane.heartbeat(tool.bindings.cursor(*self.seen)).await;
        match &answer {
            Ok(_) => self.renewal.progressed(),
            Err(_) => {
                self.renewal.unanswered(now, tool.clock.now());
            }
        }
        match read_beat(answer, self.seen) {
            Beat::More(mut news) => {
                *self.last_beat = now;
                take_addendum(tool.plane, self.id, tool.bindings, &mut news);
                for item in &news.items {
                    transcript.push_user(item.expose());
                }
                StepControl::Continue
            }
            Beat::Held => {
                self.end = Some(HookEnd::Held);
                StepControl::Stop
            }
            Beat::Gone => {
                self.end = Some(HookEnd::Gone);
                StepControl::Stop
            }
            Beat::Refused | Beat::Lost => StepControl::Continue,
        }
    }
}

enum Reported {
    /// `Some` names the fixed report sent in place of the one asked for.
    Done(Option<&'static str>),
    FollowUps(News),
    Held,
    Gone,
    Cut(ResourceKind),
    Unsendable,
    Shutdown,
}

/// The renewal budget ran out: go quiet so the lease lapses.
struct Lapsed;

enum Reconnected {
    Resume(News),
    Ended(Ending),
    Hold,
}

enum Then {
    Run,
    Resume(News),
}

struct Backoff(Duration);

impl Backoff {
    fn next(&mut self) -> Duration {
        let d = self.0;
        self.0 = (self.0 * 2).min(BACKOFF_MAX);
        d
    }
}

/// A fixed report of a stop's class, with no content.
pub fn stop_report(class: &str) -> String {
    format!("stopped: {class}")
}

pub fn reply_unusable_report(d: maknae_proto::ReplyDefect) -> String {
    use maknae_proto::ReplyDefect as D;
    let line = match d {
        D::Malformed => "the provider's reply was not a chat completion: ask the agent's administrator to check the agent's provider endpoint and model",
        D::NoChoices => "the provider's reply carried no answer: retry the task",
        D::Empty => "the provider's reply was empty: retry the task",
        D::ReasoningOnly => "the model reasoned but gave no final answer: retry the task, or ask the agent's administrator about the agent's model",
        D::TokenLimit => "the model reached its reply token limit before answering: ask for the work in smaller pieces, or ask the agent's administrator to raise the agent's output_tokens",
        D::UnknownTool => "the model asked for a tool Maknae does not offer: ask the agent's administrator about the agent's model",
        D::OverBound => "the model's reply exceeded a platform limit: ask for the work in smaller pieces",
        D::ProviderAuth => "the provider refused the agent's key, or its access to the agent's model: ask the agent's administrator to check the agent's provider key and model",
        D::ProviderRateLimit => "the provider is rate-limiting the agent's key: retry later",
        D::ProviderRejected => "the provider rejected the request: ask the agent's administrator to check the agent's model name and the Egress Daemon's journal",
        D::ProviderError => "the provider failed to answer: retry later",
    };
    format!("stopped: reply-unusable: {}: {line}", d.name())
}

fn partition_is_relative_and_canonical(partition: &str) -> bool {
    !partition.is_empty()
        && partition
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

/// `from` names the agent that gave a sub-task.
fn first_turn(persona: Option<&SecretText>, from: Option<&str>, prompt: &str) -> Zeroizing<String> {
    let given = from.map(|agent| format!("Task from agent {agent}:\n\n"));
    let given = given.as_deref().unwrap_or("");
    let held = persona.map_or(0, |p| p.expose().len() + 2);
    let mut text = Zeroizing::new(String::with_capacity(held + given.len() + prompt.len()));
    if let Some(persona) = persona {
        text.push_str(persona.expose());
        text.push_str("\n\n");
    }
    text.push_str(given);
    text.push_str(prompt);
    text
}

fn secret(text: &str) -> SecretText {
    SecretText::from(Zeroizing::new(text.to_string()))
}

pub struct TaskDriver<P, C> {
    plane: P,
    clock: C,
    config: DriverConfig,
    shutdown: Arc<AtomicBool>,
    sender: StopsSender,
    stops: Stops,
    /// The run of the delivery being worked, from its claim until its task ends.
    working: Option<Working>,
    /// Conversations to close once claiming may go on, before the next claim, each with the
    /// refusals its close has had.
    unclosed: VecDeque<(ConversationId, u8)>,
    /// A close failed and is tried again only after a back-off.
    close_retry: bool,
    held: Option<Held>,
    /// The task found `Working` by the startup heartbeat, until a claim settles it.
    leftover: Option<TaskId>,
    backoff: Backoff,
    renewal: Renewal,
}

impl<P: TaskPlane + Send, C: Clock + Send + Sync> TaskDriver<P, C> {
    pub fn new(plane: P, clock: C, config: DriverConfig) -> Self {
        let (sender, stops) = stops();
        TaskDriver {
            plane,
            clock,
            config,
            shutdown: Arc::new(AtomicBool::new(false)),
            sender,
            stops,
            working: None,
            unclosed: VecDeque::new(),
            close_retry: false,
            held: None,
            leftover: None,
            backoff: Backoff(BACKOFF_FIRST),
            renewal: Renewal::default(),
        }
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle(Arc::clone(&self.shutdown))
    }

    pub fn stops_handle(&self) -> StopsSender {
        self.sender.clone()
    }

    fn stopping(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn ended(&mut self, task: Option<TaskId>, ending: Ending) {
        self.plane.note(DriverEvent::Ended { task, ending });
    }

    /// What cuts the worked run, if it is cut.
    fn cut(&self) -> Option<ResourceKind> {
        self.stops.covers(self.working.as_ref()?.run())
    }

    /// Ends early when the worked run is cut.
    async fn pause(&mut self, d: Duration) {
        let sleep = self.clock.sleep(d);
        match self.working.as_ref().map(|w| self.stops.until(w.run())) {
            Some(cut) => {
                let _ = first(sleep, cut).await;
            }
            None => sleep.await,
        }
    }

    async fn back_off(&mut self) {
        let d = self.backoff.next();
        self.pause(d).await;
    }

    /// One poll interval at most, so a shutdown is seen.
    async fn released(&mut self) {
        let released = self.stops.released();
        let _ = first(released, self.clock.sleep(POLL_EVERY)).await;
    }

    /// Every lease-renewing request's outcome passes here (see [`Renewal`]).
    fn renewed(&mut self, sent: Duration, progress: Option<bool>) -> Result<(), Lapsed> {
        match progress {
            Some(true) => self.renewal.progressed(),
            Some(false) => {}
            None if self.renewal.unanswered(sent, self.clock.now()) => return Err(Lapsed),
            None => {}
        }
        Ok(())
    }

    async fn claim(&mut self) -> Result<Result<ClaimAnswer, String>, Lapsed> {
        let sent = self.clock.now();
        let answer = self.plane.claim().await;
        let progress = match &answer {
            Ok(ClaimAnswer::Delivered(_) | ClaimAnswer::Idle) => Some(true),
            Ok(ClaimAnswer::Refused(_)) | Err(_) => None,
        };
        self.renewed(sent, progress)?;
        Ok(answer)
    }

    async fn heartbeat(&mut self, seen: u32) -> Result<Result<BeatAnswer, String>, Lapsed> {
        let sent = self.clock.now();
        let answer = self.plane.heartbeat(seen).await;
        let progress = match &answer {
            Ok(BeatAnswer::FollowUps { .. } | BeatAnswer::State(_) | BeatAnswer::Idle) => {
                Some(true)
            }
            Ok(BeatAnswer::Refused(_)) | Err(_) => None,
        };
        self.renewed(sent, progress)?;
        Ok(answer)
    }

    async fn send_report(
        &mut self,
        text: SecretText,
        seen: Option<u32>,
    ) -> Result<Result<ReportOutcome, String>, Lapsed> {
        let sent = self.clock.now();
        let answer = self.plane.report(text, seen).await;
        let progress = match &answer {
            Ok(ReportOutcome::Acknowledged) => Some(true),
            Ok(ReportOutcome::Refused(_) | ReportOutcome::TooLarge) => Some(false),
            Err(_) => None,
        };
        self.renewed(sent, progress)?;
        Ok(answer)
    }

    /// No request for the lease, a sweep and a margin, so any lease lapses.
    async fn quiet(&mut self) {
        self.working = None;
        self.pause(UNDECODABLE_WAIT).await;
        self.renewal.progressed();
    }

    /// Returns when the shutdown handle is used. Nothing is asked of the kernel until a state
    /// is read that lets the agent claim.
    pub async fn run(&mut self) {
        self.startup().await;
        while !self.stopping() {
            self.close_unclosed().await;
            if self.stopping() {
                break;
            }
            let Some(claiming) = self.stops.try_claim() else {
                self.released().await;
                continue;
            };
            let Ok(answer) = self.claim().await else {
                drop(claiming);
                self.quiet().await;
                continue;
            };
            match answer {
                Ok(ClaimAnswer::Delivered(d)) => {
                    self.backoff = Backoff(BACKOFF_FIRST);
                    self.delivered(d, claiming).await;
                    self.working = None;
                }
                Ok(ClaimAnswer::Idle | ClaimAnswer::Refused(_)) => {
                    drop(claiming);
                    self.backoff = Backoff(BACKOFF_FIRST);
                    self.pause(POLL_EVERY).await;
                }
                Err(_) => {
                    drop(claiming);
                    self.back_off().await
                }
            }
        }
        self.plane.cite(None);
    }

    async fn startup(&mut self) {
        while !self.stopping() {
            let Some(claiming) = self.stops.try_claim() else {
                self.released().await;
                continue;
            };
            let beat = self.heartbeat(0).await;
            drop(claiming);
            let Ok(answer) = beat else {
                return self.quiet().await;
            };
            match answer {
                Ok(BeatAnswer::FollowUps { task, .. }) => {
                    self.leftover = Some(task);
                    return;
                }
                Ok(BeatAnswer::State(view)) => {
                    self.leftover = Some(view.task.to_id());
                    return;
                }
                Ok(BeatAnswer::Idle) => return,
                Ok(BeatAnswer::Refused(_)) => self.pause(POLL_EVERY).await,
                Err(_) => self.back_off().await,
            }
        }
    }

    /// Nothing is cited for a delivery whose run is covered; any other is worked under its run
    /// before the claim's guard is let go.
    async fn delivered(&mut self, d: TaskDelivery, claiming: Claiming) {
        let (id, verified) = match self.plane.verify(&d.signed) {
            Ok(task) => (task.task.task_id, Ok(task)),
            Err(Unverified::Failed { task, class }) => (task, Err(class)),
            Err(Unverified::Undecodable) => {
                drop(claiming);
                self.ended(None, Ending::Undecodable);
                self.quiet().await;
                return;
            }
        };
        let run = TaskRun {
            task: id,
            run: d.run,
        };
        if let Some(kind) = self.stops.covers(run) {
            if self.leftover == Some(id) {
                self.leftover = None;
            }
            if let Some(held) = self.held.take_if(|h| h.id == id) {
                self.close(&held.session).await;
            }
            drop(claiming);
            self.ended(Some(id), Ending::Cut(kind));
            return;
        }
        self.working = Some(self.stops.working(run));
        drop(claiming);
        let (partition, fresh) = (d.partition.as_str(), d.fresh);
        let task = match verified {
            Ok(task) => task,
            Err(class) => {
                if self.leftover == Some(id) {
                    self.leftover = None;
                }
                if let Some(held) = self.held.take_if(|h| h.id == id) {
                    self.drop_held(held).await;
                }
                self.cite_and_report(id, refusal_report(class), Ending::Unverified(class))
                    .await;
                return;
            }
        };
        let leftover = self.leftover.take();
        if let Some(mut held) = self.held.take() {
            if held.id == id && !fresh {
                held.run = run;
                self.plane.cite(Some(id));
                self.work(held, Then::Resume(News::default())).await;
                return;
            }
            self.drop_held(held).await;
        }
        if leftover == Some(id) && !fresh {
            self.cite_and_report(id, RESTARTED.into(), Ending::Restarted)
                .await;
            return;
        }
        self.start(task, run, partition).await;
    }

    /// Closes, uncited, the conversation of a held task the kernel no longer delivers.
    async fn drop_held(&mut self, held: Held) {
        self.close(&held.session).await;
    }

    /// While claiming is stopped the kernel may refuse a close, so it is put off until
    /// claiming may go on, as is a close that failed for a reason that may pass.
    async fn close(&mut self, session: &Session) {
        let Some(id) = session.kernel_conversation().cloned() else {
            return;
        };
        if !self.stops.may_claim() {
            return self.put_off_close(id, 0);
        }
        if let Err(e) = self.plane.close(&id).await {
            if let Some(refusals) = self.close_failed(e, 0) {
                self.put_off_close(id, refusals);
            }
        }
    }

    /// Notes a failed close; the refusals it has had when it is to be tried again, after a
    /// back-off.
    fn close_failed(&mut self, e: PlaneError, refusals: u8) -> Option<u8> {
        let (retried, refusals) = match &e {
            PlaneError::Transport(_) | PlaneError::Unavailable => (true, refusals),
            PlaneError::Refused => (refusals + 1 < CLOSE_REFUSALS_MAX, refusals + 1),
            PlaneError::FrameTooLarge
            | PlaneError::Malformed
            | PlaneError::ReplyUnusable(_)
            | PlaneError::Declined { .. } => (false, refusals),
        };
        self.plane.note(DriverEvent::CloseFailed(e));
        self.close_retry |= retried;
        retried.then_some(refusals)
    }

    fn put_off_close(&mut self, id: ConversationId, refusals: u8) {
        if self.unclosed.len() == UNCLOSED_MAX {
            self.unclosed.pop_front();
        }
        self.unclosed.push_back((id, refusals));
    }

    async fn close_unclosed(&mut self) {
        if !self.stops.may_claim() {
            return;
        }
        if std::mem::take(&mut self.close_retry) {
            self.back_off().await;
        }
        while self.stops.may_claim() && !self.stopping() {
            let Some((id, refusals)) = self.unclosed.pop_front() else {
                return;
            };
            if let Err(e) = self.plane.close(&id).await {
                if let Some(refusals) = self.close_failed(e, refusals) {
                    self.unclosed.push_front((id, refusals));
                    return;
                }
            }
        }
    }

    async fn cite_and_report(&mut self, id: TaskId, text: String, ending: Ending) {
        self.plane.cite(Some(id));
        let done = self.report(secret(&text), false, &mut 0).await;
        self.conclude(id, None, fixed_ending(done, ending)).await;
    }

    /// Uncites, then closes the task's conversation as `close` does.
    async fn conclude(&mut self, id: TaskId, session: Option<&Session>, ending: Ending) {
        self.plane.cite(None);
        let ending = match (ending, self.cut()) {
            (Ending::Gone, Some(kind)) => Ending::Cut(kind),
            (ending, _) => ending,
        };
        self.ended(Some(id), ending);
        if let Some(session) = session {
            match ending {
                Ending::Answered
                | Ending::Stopped(_)
                | Ending::Gone
                | Ending::Held
                | Ending::Cut(_) => self.close(session).await,
                // Nothing is sent while the task lapses.
                Ending::Unsendable => {
                    if let Some(id) = session.kernel_conversation() {
                        self.put_off_close(id.clone(), 0);
                    }
                }
                // A shutdown makes no further request.
                Ending::Shutdown => {}
                // These end before a conversation is opened.
                Ending::Unverified(_) | Ending::Undecodable | Ending::Restarted => {}
            }
        }
        if ending == Ending::Unsendable {
            self.quiet().await;
        }
    }

    /// One content report. When it is not acknowledged and the task is still
    /// `Working` with nothing new, the content-free `stopped: report refused`
    /// follows once; a fixed report that is not acknowledged is `Unsendable`.
    async fn report(&mut self, text: SecretText, content: bool, seen: &mut u32) -> Reported {
        let mut text = text;
        let mut content = content;
        let mut fixed = None;
        loop {
            if self.stopping() {
                return Reported::Shutdown;
            }
            if let Some(kind) = self.cut() {
                return Reported::Cut(kind);
            }
            let checked = content.then_some(*seen);
            let Ok(answer) = self.send_report(text, checked).await else {
                return Reported::Unsendable;
            };
            match answer {
                Ok(ReportOutcome::Acknowledged) => {
                    self.backoff = Backoff(BACKOFF_FIRST);
                    return Reported::Done(fixed);
                }
                Ok(ReportOutcome::TooLarge) if content => {
                    text = secret(&stop_report(TOO_LARGE));
                    content = false;
                    fixed = Some(TOO_LARGE);
                    continue;
                }
                Ok(ReportOutcome::TooLarge) => return Reported::Unsendable,
                Ok(ReportOutcome::Refused(_)) | Err(_) => {}
            }
            loop {
                if self.stopping() {
                    return Reported::Shutdown;
                }
                if let Some(kind) = self.cut() {
                    return Reported::Cut(kind);
                }
                let Ok(answer) = self.heartbeat(*seen).await else {
                    return Reported::Unsendable;
                };
                match read_beat(answer, seen) {
                    Beat::More(news) if content && !news.items.is_empty() => {
                        return Reported::FollowUps(news)
                    }
                    Beat::More(_) => break,
                    Beat::Held => return Reported::Held,
                    Beat::Gone => return Reported::Gone,
                    Beat::Refused | Beat::Lost => self.back_off().await,
                }
            }
            if !content {
                return Reported::Unsendable;
            }
            text = secret(&stop_report(REPORT_REFUSED));
            content = false;
            fixed = Some(REPORT_REFUSED);
        }
    }

    async fn start(&mut self, task: SignedTask, run: TaskRun, partition: &str) {
        let id = task.task.task_id;
        self.plane.cite(Some(id));
        let cwd = format!("{}/{partition}", self.config.home);
        let made = match partition_is_relative_and_canonical(partition) {
            true => self.make_partition(&cwd).await,
            false => Prepared::Done(false),
        };
        match made {
            Prepared::Done(true) => {}
            Prepared::Done(false) => {
                return self
                    .stop_cited(id, None, PARTITION_UNAVAILABLE, &mut 0)
                    .await
            }
            Prepared::Cut(kind) => return self.conclude(id, None, Ending::Cut(kind)).await,
        }
        let persona = match self.persona(partition).await {
            Prepared::Done(Ok(persona)) => persona,
            Prepared::Done(Err(_)) => {
                return self.stop_cited(id, None, PERSONA_UNAVAILABLE, &mut 0).await
            }
            Prepared::Cut(kind) => return self.conclude(id, None, Ending::Cut(kind)).await,
        };
        if let Some(kind) = self.cut() {
            return self.conclude(id, None, Ending::Cut(kind)).await;
        }
        let Ask::Prompt { prompt } = &task.task.ask;
        let from = match &task.task.tasker {
            maknae_proto::Tasker::Agent { agent, .. } => Some(agent.as_str()),
            maknae_proto::Tasker::Uid(_) | maknae_proto::Tasker::Remote(_) => None,
        };
        let first = first_turn(persona.as_ref(), from, prompt.expose());
        let opened = Session::open(
            &mut self.plane,
            Path::new(&cwd),
            &crate::plane::OpenScope::default(),
            &first,
            self.config.budget,
            self.config.context,
            Some(self.config.home.clone()),
        )
        .await;
        let Ok(mut session) = opened else {
            return self.stop_cited(id, None, SESSION_UNAVAILABLE, &mut 0).await;
        };
        session.share_stop(Arc::clone(&self.shutdown));
        let held = Held {
            id,
            run,
            session,
            cwd,
            bindings: Bound::of(task.task.bindings.clone()),
            seen: 0,
            last_beat: self.clock.now(),
            answer: None,
            resumes: 0,
        };
        self.work(held, Then::Run).await;
    }

    async fn make_partition(&mut self, cwd: &str) -> Prepared<bool> {
        for dir in [cwd.to_string(), format!("{cwd}/tmp")] {
            if let Some(kind) = self.cut() {
                return Prepared::Cut(kind);
            }
            match self.plane.make_partition_dir(&dir).await {
                WriteOutcome::Applied(_) => {}
                WriteOutcome::Stale
                | WriteOutcome::Unavailable
                | WriteOutcome::Unknown
                | WriteOutcome::NotSent
                | WriteOutcome::Protected(_) => return Prepared::Done(false),
            }
        }
        Prepared::Done(true)
    }

    async fn persona(&mut self, partition: &str) -> Prepared<Result<Option<SecretText>, String>> {
        let order: &[PersonaAt<'_>] = match self.config.persona {
            PersonaMode::Admin => &[PersonaAt::Etc],
            PersonaMode::Own => &[
                PersonaAt::Partition(partition),
                PersonaAt::Home,
                PersonaAt::Etc,
            ],
        };
        for at in order {
            if let Some(kind) = self.cut() {
                return Prepared::Cut(kind);
            }
            match self.plane.persona(*at).await {
                Ok(Some(text)) => return Prepared::Done(Ok(Some(text))),
                Ok(None) => {}
                Err(e) => return Prepared::Done(Err(e)),
            }
        }
        Prepared::Done(Ok(None))
    }

    async fn stop_cited(
        &mut self,
        id: TaskId,
        session: Option<&Session>,
        class: &'static str,
        seen: &mut u32,
    ) {
        self.stop_cited_with(id, session, class, stop_report(class), seen)
            .await;
    }

    async fn stop_cited_with(
        &mut self,
        id: TaskId,
        session: Option<&Session>,
        class: &'static str,
        report: String,
        seen: &mut u32,
    ) {
        let done = self.report(secret(&report), false, seen).await;
        self.conclude(id, session, fixed_ending(done, Ending::Stopped(class)))
            .await;
    }

    async fn work(&mut self, mut held: Held, then: Then) {
        let mut then = then;
        loop {
            let mut events = vec![];
            if let Then::Resume(news) = &mut then {
                take_addendum(&mut self.plane, held.id, &mut held.bindings, news);
            }
            let mut hook = TaskHook {
                id: held.id,
                shutdown: &self.shutdown,
                seen: &mut held.seen,
                last_beat: &mut held.last_beat,
                renewal: &mut self.renewal,
                end: None,
            };
            let mut tool = Tool {
                plane: &mut self.plane,
                clock: &mut self.clock,
                shutdown: &self.shutdown,
                cwd: &held.cwd,
                bindings: &mut held.bindings,
            };
            let cut = self.stops.until(held.run);
            let ended = match then {
                Then::Run => {
                    held.session
                        .run_until(&mut tool, &mut hook, cut, &mut |e| events.push(e))
                        .await
                }
                Then::Resume(news) => {
                    held.session
                        .resume_until(&mut tool, &news.items, &mut hook, cut, &mut |e| {
                            events.push(e)
                        })
                        .await
                }
            };
            let end = hook.end;
            for e in events {
                self.plane.note(DriverEvent::Loop(e));
            }
            let outcome = match ended {
                Ended::Ran(outcome) => outcome,
                Ended::Interrupted(kind) => {
                    return self
                        .conclude(held.id, Some(&held.session), Ending::Cut(kind))
                        .await;
                }
            };
            if let Some(answer) = outcome.answer {
                held.answer = Some(answer.into_inner());
            }
            let stopped = match outcome.stopped {
                None | Some(StopReason::NothingPending) => match held.answer.take() {
                    Some(answer) => match self.done(&mut held, SecretText::from(answer)).await {
                        Ok(news) => {
                            then = Then::Resume(news);
                            continue;
                        }
                        Err(ending) => {
                            return self.conclude(held.id, Some(&held.session), ending).await
                        }
                    },
                    None => StopReason::NothingPending,
                },
                Some(reason) => reason,
            };
            let report = match &stopped {
                StopReason::ReplyUnusable(d) => Some(reply_unusable_report(*d)),
                _ => None,
            };
            let class = match stopped {
                StopReason::Stopped => {
                    let ending = match end {
                        Some(HookEnd::Held) => Ending::Held,
                        Some(HookEnd::Gone) => Ending::Gone,
                        None => Ending::Shutdown,
                    };
                    return self.conclude(held.id, Some(&held.session), ending).await;
                }
                StopReason::Transport(_) if held.resumes < MAX_RESUMES => {
                    held.resumes += 1;
                    match self.reconnect(&mut held).await {
                        Reconnected::Resume(news) => {
                            then = Then::Resume(news);
                            continue;
                        }
                        Reconnected::Ended(ending) => {
                            return self.conclude(held.id, Some(&held.session), ending).await
                        }
                        Reconnected::Hold => {
                            self.plane.cite(None);
                            self.held = Some(held);
                            return;
                        }
                    }
                }
                reason @ (StopReason::Transport(_)
                | StopReason::StepBudget
                | StopReason::TooManyToolCalls(_)
                | StopReason::FrameBound
                | StopReason::PromptRefused
                | StopReason::PromptMalformed
                | StopReason::ReplyUnusable(_)
                | StopReason::EgressUnavailable
                | StopReason::ContextBudget
                | StopReason::NothingPending) => stop_class(&reason),
            };
            let id = held.id;
            let report = report.unwrap_or_else(|| stop_report(class));
            return self
                .stop_cited_with(id, Some(&held.session), class, report, &mut held.seen)
                .await;
        }
    }

    /// Ending 1. `Ok` carries follow-ups to continue the session with.
    async fn done(&mut self, held: &mut Held, answer: SecretText) -> Result<News, Ending> {
        loop {
            if self.stopping() {
                return Err(Ending::Shutdown);
            }
            if let Some(kind) = self.cut() {
                return Err(Ending::Cut(kind));
            }
            let Ok(beat) = self.heartbeat(held.bindings.cursor(held.seen)).await else {
                return Err(Ending::Unsendable);
            };
            match read_beat(beat, &mut held.seen) {
                Beat::More(news) if !news.items.is_empty() => return Ok(news),
                Beat::More(_) => break,
                Beat::Held => return Err(Ending::Held),
                Beat::Gone => return Err(Ending::Gone),
                Beat::Refused => self.pause(POLL_EVERY).await,
                Beat::Lost => self.back_off().await,
            }
        }
        match self.report(answer, true, &mut held.seen).await {
            Reported::FollowUps(news) => Ok(news),
            done => Err(fixed_ending(done, Ending::Answered)),
        }
    }

    /// Ending 9. A refused heartbeat holds the task for the claim that re-delivers it.
    async fn reconnect(&mut self, held: &mut Held) -> Reconnected {
        self.backoff = Backoff(BACKOFF_FIRST);
        loop {
            self.back_off().await;
            if self.stopping() {
                return Reconnected::Ended(Ending::Shutdown);
            }
            if let Some(kind) = self.cut() {
                return Reconnected::Ended(Ending::Cut(kind));
            }
            let Ok(answer) = self.heartbeat(held.bindings.cursor(held.seen)).await else {
                return Reconnected::Ended(Ending::Unsendable);
            };
            match read_beat(answer, &mut held.seen) {
                Beat::More(news) => return Reconnected::Resume(news),
                Beat::Held => return Reconnected::Ended(Ending::Held),
                Beat::Gone => return Reconnected::Ended(Ending::Gone),
                Beat::Refused => return Reconnected::Hold,
                Beat::Lost => {}
            }
        }
    }
}

/// `asked` is the ending of a report acknowledged as it was sent.
fn fixed_ending(done: Reported, asked: Ending) -> Ending {
    match done {
        Reported::Done(None) | Reported::FollowUps(_) => asked,
        Reported::Done(Some(class)) => Ending::Stopped(class),
        Reported::Held => Ending::Held,
        Reported::Gone => Ending::Gone,
        Reported::Cut(kind) => Ending::Cut(kind),
        Reported::Shutdown => Ending::Shutdown,
        Reported::Unsendable => Ending::Unsendable,
    }
}

fn stop_class(reason: &StopReason) -> &'static str {
    match reason {
        StopReason::StepBudget => "step-budget",
        StopReason::TooManyToolCalls(_) => "too-many-tool-calls",
        StopReason::FrameBound => "frame-bound",
        StopReason::PromptRefused => "prompt-refused",
        StopReason::PromptMalformed => "prompt-malformed",
        StopReason::ReplyUnusable(_) => "reply-unusable",
        StopReason::EgressUnavailable => "egress-unavailable",
        StopReason::ContextBudget => "context-budget",
        StopReason::NothingPending => "nothing-pending",
        StopReason::Transport(_) => "transport",
        StopReason::Stopped => "stopped",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plane::{ListOutcome, PlaneError, ReadBasis, ReadOutcome, StatOutcome};
    use crate::task::Refused;
    use maknae_proto::desired::{Ack, AgentResource, Applied, State};
    use maknae_proto::{
        ContentBlock, ConversationId, ConversationView, Labels, PromptReply, ProposedToolCall,
        ProtoErrCode, TaskDelivery, TaskObject, TaskRef, TaskSignature, TaskView, Tasker, Turn,
    };
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    const HOME: &str = "/home/hobi";
    const PART: &str = "tasks/users/1000";
    const CONV: &str = "00112233445566778899aabbccddeeff";

    #[derive(Default)]
    struct World {
        log: Vec<String>,
        events: Vec<DriverEvent>,
        now: Duration,
        shutdown: Option<ShutdownHandle>,
        sent: Vec<Vec<Turn>>,
        report_seen: Vec<Option<u32>>,
        first_lost: Option<Duration>,
        quiet_at: Option<Duration>,
        stop_on_quiet: bool,
        submitted: Vec<Vec<BindingRequest>>,
        stops: Option<StopsSender>,
        cited: Option<TaskId>,
        stopped_at: Option<usize>,
        /// The agent's ack as each logged call was made.
        acks: Vec<(String, Ack)>,
        sleeps: usize,
        /// After this many sleeps, the state is read.
        read_at: Option<(usize, State<AgentResource>)>,
        shutdown_at_sleep: Option<usize>,
    }
    type Shared = Arc<Mutex<World>>;

    struct FakeClock(Shared);
    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            self.0.lock().unwrap().now
        }
        fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send {
            let mut w = self.0.lock().unwrap();
            if d == UNDECODABLE_WAIT && w.quiet_at.is_none() {
                w.quiet_at = Some(w.now);
                if w.stop_on_quiet {
                    w.shutdown.as_ref().unwrap().shut_down();
                }
            }
            w.now += d;
            w.log.push(format!("sleep {}", d.as_secs()));
            w.sleeps += 1;
            assert!(w.sleeps < 1000, "the driver did not settle");
            if w.read_at.as_ref().is_some_and(|(at, _)| *at == w.sleeps) {
                let (_, state) = w.read_at.take().unwrap();
                let sender = w.stops.clone().unwrap();
                sender.replace(state);
                w.acks.push(("read".into(), sender.ack()));
            }
            if w.shutdown_at_sleep == Some(w.sleeps) {
                w.shutdown.as_ref().unwrap().shut_down();
            }
            std::future::ready(())
        }
    }

    #[derive(Default)]
    struct Fake {
        w: Shared,
        claims: VecDeque<Result<ClaimAnswer, String>>,
        beats: VecDeque<Result<BeatAnswer, String>>,
        reports: VecDeque<Result<ReportOutcome, String>>,
        mkdirs: VecDeque<WriteOutcome>,
        tasks: HashMap<u8, Result<SignedTask, Unverified>>,
        addenda: HashMap<u8, Result<SignedAddendum, VerifyClass>>,
        personas: HashMap<String, Result<Option<SecretText>, String>>,
        replies: VecDeque<Result<PromptReply, PlaneError>>,
        step_cost: Duration,
        shutdown_at_prompt: Option<usize>,
        shutdown_on_report: bool,
        open_error: Option<PlaneError>,
        close_error: Option<PlaneError>,
        /// The answers to the closes after `close_error`, in order; then each is taken.
        close_errors: VecDeque<PlaneError>,
        closes: usize,
        /// The agent's own stop is read during this close.
        stop_at_close: Option<usize>,
        shutdown_at_close: Option<usize>,
        /// A task's stop arrives with the agent's own, its entry first.
        stop_with_agent: bool,
        lose_beats: bool,
        lose_claims: bool,
        lose_reports: bool,
        refuse_beats: bool,
        refuse_claims: bool,
        calls: usize,
        accept_subs: bool,
        diagnostics: Vec<String>,
        forges: Option<Vec<Forge>>,
        stop_at: Option<(StopAt, Stop)>,
        stop_for: Option<TaskId>,
        /// The step's call never returns once its stop is read, as a cut call does not.
        hang: bool,
        configured_tools: Vec<&'static str>,
        /// The states read while each claim is outstanding, in order.
        claim_states: VecDeque<Vec<State<AgentResource>>>,
        /// No state is read before the driver starts.
        unread: bool,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StopAt {
        Prompt(usize),
        Call(&'static str),
        Beat,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Stop {
        Task,
        Agent,
        Everything,
    }

    fn state(generation: u64, stopped: Vec<AgentResource>) -> State<AgentResource> {
        State {
            epoch: 7,
            generation,
            stopped,
        }
    }

    fn run_of(n: u8, run: u64) -> AgentResource {
        AgentResource::Task(TaskRun { task: id(n), run })
    }

    /// The state read next, at the next generation.
    fn read_next(w: &World, stopped: Vec<AgentResource>) {
        let sender = w.stops.as_ref().unwrap();
        sender.replace(state(sender.ack().received + 1, stopped));
    }

    impl Fake {
        /// Reads the stop at its call; `true` when the call then never returns.
        fn stops_at(&mut self, at: StopAt) -> bool {
            let Some((when, stop)) = self.stop_at else {
                return false;
            };
            let mut w = self.w.lock().unwrap();
            let due = match when {
                StopAt::Prompt(_) | StopAt::Call(_) => at == when,
                StopAt::Beat => at == when && !w.sent.is_empty(),
            };
            if !due {
                return false;
            }
            self.stop_at = None;
            match stop {
                Stop::Task => {
                    let task = self.stop_for.or(w.cited).unwrap();
                    let mut stopped = vec![run_of(task.0[0], 1)];
                    if self.stop_with_agent {
                        stopped.push(AgentResource::Agent);
                    }
                    read_next(&w, stopped);
                }
                Stop::Agent => read_next(&w, vec![AgentResource::Agent]),
                Stop::Everything => w.stops.as_ref().unwrap().stop_everything(),
            }
            w.stopped_at = Some(w.log.len());
            let ack = w.stops.as_ref().unwrap().ack();
            w.acks.push(("stopped".into(), ack));
            self.hang && self.stop_for.is_none()
        }

        fn log(&mut self, line: String) {
            self.calls += 1;
            assert!(self.calls < 400, "the driver did not settle");
            let mut w = self.w.lock().unwrap();
            if let Some(ack) = w.stops.as_ref().map(StopsSender::ack) {
                w.acks.push((line.clone(), ack));
            }
            w.log.push(line);
        }

        /// The request reached the kernel; its reply did not come back.
        fn lost<T>(&mut self) -> Result<T, String> {
            let mut w = self.w.lock().unwrap();
            if w.first_lost.is_none() {
                w.first_lost = Some(w.now);
            }
            Err("reply lost".into())
        }

        /// The kernel answered, but refused: a refusal can follow a renewal.
        fn refusal(&mut self) {
            let mut w = self.w.lock().unwrap();
            if w.first_lost.is_none() {
                w.first_lost = Some(w.now);
            }
        }
    }

    fn tag(id: &TaskId) -> String {
        format!("t{}", id.0[0])
    }

    impl Plane for Fake {
        async fn tool_forms(&mut self, _: &str, _: Option<&str>) -> crate::plane::ToolFormsOutcome {
            crate::plane::ToolFormsOutcome::Unavailable
        }
        async fn web_fetch(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> crate::plane::WebOutcome {
            crate::plane::WebOutcome::Unavailable
        }
        async fn web_search(
            &mut self,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> crate::plane::WebOutcome {
            crate::plane::WebOutcome::Unavailable
        }
        async fn is_configured(&mut self, entry: &str) -> bool {
            self.configured_tools.contains(&entry)
        }
        async fn configured(
            &mut self,
            _: &str,
            cwd: Option<&Path>,
            _: &AtomicBool,
            call: crate::call::ConfiguredCall,
        ) -> crate::plane::ConfiguredOutcome {
            let cwd = cwd.map_or("-".into(), |c| c.display().to_string());
            self.log(format!("configured {} {cwd}", call.entry));
            if self.stops_at(StopAt::Call("configured")) {
                std::future::pending::<()>().await;
            }
            crate::testutil::status_only_exit(0)
        }
        async fn open(
            &mut self,
            cwd: &Path,
            s: &crate::plane::OpenScope,
        ) -> Result<crate::plane::Opened, PlaneError> {
            assert!(s.sensitive.is_empty());
            self.log(format!("open {}", cwd.display()));
            self.stops_at(StopAt::Call("open"));
            match self.open_error.take() {
                Some(e) => Err(e),
                None => Ok(crate::plane::Opened {
                    id: ConversationId::parse(CONV).unwrap(),
                    bindings: Vec::new(),
                }),
            }
        }
        async fn close(&mut self, c: &ConversationId) -> Result<ConversationView, PlaneError> {
            self.log(format!("close {}", c.as_str()));
            self.closes += 1;
            {
                let mut w = self.w.lock().unwrap();
                if self.stop_at_close == Some(self.closes) {
                    read_next(&w, vec![AgentResource::Agent]);
                }
                if self.shutdown_at_close == Some(self.closes) {
                    w.shutdown.as_ref().unwrap().shut_down();
                }
                if let Some(ack) = w.stops.as_ref().map(StopsSender::ack) {
                    w.acks.push(("close".into(), ack));
                }
            }
            match self
                .close_error
                .take()
                .or_else(|| self.close_errors.pop_front())
            {
                Some(e) => Err(e),
                None => Ok(ConversationView {
                    conversation: c.clone(),
                    cwd: format!("{HOME}/{PART}"),
                    opened_at: 0,
                    last_active: 0,
                    turns: 0,
                    bytes: 0,
                    chain_head: String::new(),
                    bindings: Vec::new(),
                }),
            }
        }
        async fn prompt(&mut self, _: &str, turns: &[Turn]) -> Result<PromptReply, PlaneError> {
            self.log(format!("prompt {}", turns.len()));
            let n = {
                let mut w = self.w.lock().unwrap();
                w.now += self.step_cost;
                w.sent.push(turns.to_vec());
                w.sent.len()
            };
            if self.shutdown_at_prompt == Some(n) {
                let w = self.w.lock().unwrap();
                w.shutdown.as_ref().unwrap().shut_down();
            }
            if self.stops_at(StopAt::Prompt(n)) {
                std::future::pending::<()>().await;
            }
            self.replies.pop_front().expect("prompt script exhausted")
        }
        async fn read(&mut self, _: &str, p: &str, _: maknae_proto::PageRequest) -> ReadOutcome {
            self.log(format!("read {p}"));
            if self.stops_at(StopAt::Call("read")) {
                std::future::pending::<()>().await;
            }
            ReadOutcome::Unavailable
        }
        async fn write(&mut self, _: &str, p: &str, _: &[u8], _: ReadBasis) -> WriteOutcome {
            self.log(format!("write {p}"));
            if self.stops_at(StopAt::Call("write")) {
                std::future::pending::<()>().await;
            }
            WriteOutcome::Unavailable
        }
        async fn list(&mut self, _: &str, p: &str, _: Option<&str>) -> ListOutcome {
            self.log(format!("list {p}"));
            if self.stops_at(StopAt::Call("list")) {
                std::future::pending::<()>().await;
            }
            self.diagnostics.push(format!("listed {p}"));
            ListOutcome::Unavailable
        }
        async fn stat(&mut self, _: &str, p: &str) -> StatOutcome {
            self.log(format!("stat {p}"));
            if self.stops_at(StopAt::Call("stat")) {
                std::future::pending::<()>().await;
            }
            StatOutcome::Unavailable
        }
        async fn mkdir(&mut self, _: &str, p: &str) -> crate::plane::MkdirOutcome {
            self.log(format!("mkdir {p}"));
            if self.stops_at(StopAt::Call("mkdir")) {
                std::future::pending::<()>().await;
            }
            crate::plane::MkdirOutcome::Unavailable
        }
        async fn delete(&mut self, _: &str, p: &str, r: bool) -> crate::plane::DeleteOutcome {
            self.log(format!("delete {p} {r}"));
            if self.stops_at(StopAt::Call("delete")) {
                std::future::pending::<()>().await;
            }
            crate::plane::DeleteOutcome::Unavailable
        }
        fn take_diagnostics(&mut self) -> Vec<String> {
            std::mem::take(&mut self.diagnostics)
        }
    }

    impl TaskPlane for Fake {
        async fn claim(&mut self) -> Result<ClaimAnswer, String> {
            self.log("claim".into());
            if let Some(states) = self.claim_states.pop_front() {
                let mut w = self.w.lock().unwrap();
                let sender = w.stops.clone().unwrap();
                for state in states {
                    sender.replace(state);
                }
                w.acks.push(("claim read".into(), sender.ack()));
            }
            match self.claims.pop_front() {
                Some(a) => a,
                None if self.lose_claims => self.lost(),
                None if self.refuse_claims => {
                    self.refusal();
                    Ok(ClaimAnswer::Refused(refused()))
                }
                None => {
                    let w = self.w.lock().unwrap();
                    w.shutdown.as_ref().unwrap().shut_down();
                    Ok(ClaimAnswer::Idle)
                }
            }
        }
        async fn heartbeat(&mut self, seen: u32) -> Result<BeatAnswer, String> {
            self.log(format!("beat {seen}"));
            if self.stops_at(StopAt::Beat) {
                std::future::pending::<()>().await;
            }
            if self.beats.is_empty() && self.lose_beats {
                return self.lost();
            }
            if self.beats.is_empty() && self.refuse_beats {
                self.refusal();
                return Ok(BeatAnswer::Refused(refused()));
            }
            self.beats.pop_front().unwrap_or(Ok(BeatAnswer::FollowUps {
                task: id(1),
                from: seen,
                items: vec![],
                addendum: None,
            }))
        }
        async fn report(
            &mut self,
            text: SecretText,
            seen: Option<u32>,
        ) -> Result<ReportOutcome, String> {
            self.log(format!("report {}", text.expose()));
            self.w.lock().unwrap().report_seen.push(seen);
            if self.shutdown_on_report {
                let w = self.w.lock().unwrap();
                w.shutdown.as_ref().unwrap().shut_down();
            }
            match self.reports.pop_front() {
                Some(r) => r,
                None if self.lose_reports => self.lost(),
                None => Ok(ReportOutcome::Acknowledged),
            }
        }
        fn cite(&mut self, task: Option<TaskId>) {
            self.w.lock().unwrap().cited = task;
            self.log(match task {
                Some(id) => format!("cite {}", tag(&id)),
                None => "uncite".into(),
            });
        }
        fn forges(&self) -> Option<Vec<Forge>> {
            self.forges.clone()
        }
        async fn submit(
            &mut self,
            agent: &str,
            _: SecretText,
            bindings: Vec<BindingRequest>,
        ) -> Result<TaskView, TaskerFail> {
            self.w.lock().unwrap().submitted.push(bindings);
            self.log(format!("submit {agent}"));
            if self.stops_at(StopAt::Call("submit")) {
                std::future::pending::<()>().await;
            }
            match self.accept_subs {
                true => Ok(view(TaskState::Queued)),
                false => Err(TaskerFail::Refused),
            }
        }
        async fn sub_status(&mut self, _: &TaskRef) -> Result<TaskView, TaskerFail> {
            self.log("sub status".into());
            if self.stops_at(StopAt::Call("sub status")) {
                std::future::pending::<()>().await;
            }
            Err(TaskerFail::Refused)
        }
        async fn collect_one(
            &mut self,
            _: &str,
            _: &TaskRef,
            _: Option<TaskCursor>,
        ) -> Result<TaskReportPage, TaskerFail> {
            Err(TaskerFail::Refused)
        }
        async fn end_sub(&mut self, _: &TaskRef, _: bool) {}
        async fn store_report(&mut self, _: &str, p: &str, _: &[u8]) -> WriteOutcome {
            self.log(format!("write {p}"));
            WriteOutcome::Unavailable
        }
        async fn make_partition_dir(&mut self, path: &str) -> WriteOutcome {
            self.log(format!("mkdir {path} true"));
            self.stops_at(StopAt::Call(match path.ends_with("/tmp") {
                true => "mkdir tmp",
                false => "mkdir partition",
            }));
            self.mkdirs
                .pop_front()
                .unwrap_or(WriteOutcome::Applied(None))
        }
        fn verify(&mut self, signed: &Bytes) -> Result<SignedTask, Unverified> {
            self.log("verify".into());
            self.tasks[&signed.0[0]].clone()
        }
        fn verify_addendum(
            &mut self,
            task: &TaskId,
            signed: &Bytes,
        ) -> Result<SignedAddendum, VerifyClass> {
            self.log(format!("verify addendum {}", tag(task)));
            self.addenda[&signed.0[0]].clone()
        }
        async fn persona(&mut self, at: PersonaAt<'_>) -> Result<Option<SecretText>, String> {
            let key = match at {
                PersonaAt::Etc => "etc".to_string(),
                PersonaAt::Home => "home".to_string(),
                PersonaAt::Partition(p) => format!("partition {p}"),
            };
            self.log(format!("persona {key}"));
            self.stops_at(StopAt::Call(match at {
                PersonaAt::Etc => "persona etc",
                PersonaAt::Home => "persona home",
                PersonaAt::Partition(_) => "persona partition",
            }));
            self.personas.get(&key).cloned().unwrap_or(Ok(None))
        }
        fn note(&mut self, event: DriverEvent) {
            if let DriverEvent::Ended { .. }
            | DriverEvent::AddendumRefused { .. }
            | DriverEvent::Loop(LoopEvent::Diagnostic(_)) = event
            {
                self.w.lock().unwrap().events.push(event);
            }
        }
    }

    fn st(s: &str) -> SecretText {
        SecretText::from(Zeroizing::new(s.into()))
    }
    fn id(n: u8) -> TaskId {
        TaskId([n; 16])
    }
    fn signed(n: u8, prompt: &str) -> SignedTask {
        SignedTask {
            task: TaskObject {
                schema: maknae_proto::TASK_SCHEMA.into(),
                version: maknae_proto::TASK_VERSION,
                task_id: id(n),
                tasker: Tasker::Uid(1000),
                parent: None,
                agent: "hobi".into(),
                ask: Ask::Prompt { prompt: st(prompt) },
                labels: Labels {},
                bindings: vec![],
                reach: vec![],
            },
            signature: TaskSignature {
                alg: "alg".into(),
                leaf: Bytes::new(Zeroizing::new(vec![1])),
                chain: vec![],
                sig: Bytes::new(Zeroizing::new(vec![2])),
            },
        }
    }
    fn delivered(n: u8, partition: &str) -> Result<ClaimAnswer, String> {
        handed(n, partition, false)
    }
    fn delivered_fresh(n: u8, partition: &str) -> Result<ClaimAnswer, String> {
        handed(n, partition, true)
    }
    fn handed(n: u8, partition: &str, fresh: bool) -> Result<ClaimAnswer, String> {
        handed_run(n, 1, partition, fresh)
    }
    fn handed_run(n: u8, run: u64, partition: &str, fresh: bool) -> Result<ClaimAnswer, String> {
        Ok(ClaimAnswer::Delivered(TaskDelivery {
            signed: Bytes::new(Zeroizing::new(vec![n])),
            partition: partition.into(),
            fresh,
            run,
        }))
    }
    fn view(state: TaskState) -> TaskView {
        TaskView {
            task: TaskRef::from_id(&id(1)),
            agent: "hobi".into(),
            state,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: maknae_proto::TaskCursor::from_seq(1),
            bindings: vec![],
            reach: vec![],
        }
    }
    fn refused() -> Refused {
        Refused {
            code: ProtoErrCode::Unauthorized,
            message: "no".into(),
        }
    }
    fn follow_ups(from: u32, items: &[&str]) -> Result<BeatAnswer, String> {
        Ok(BeatAnswer::FollowUps {
            task: id(1),
            from,
            items: items.iter().map(|s| st(s)).collect(),
            addendum: None,
        })
    }
    fn answer(s: &str) -> Result<PromptReply, PlaneError> {
        Ok(PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![ContentBlock::Text { text: st(s) }],
            tool_calls: vec![],
            usage: None,
        })
    }
    fn call(name: &str, call_id: &str, arguments: &str) -> Result<PromptReply, PlaneError> {
        Ok(PromptReply {
            menu_bytes: 0,
            reasoning: None,
            blocks: vec![],
            tool_calls: vec![ProposedToolCall {
                form: None,
                name: name.into(),
                call_id: call_id.into(),
                arguments: st(arguments),
                refused: None,
            }],
            usage: None,
        })
    }
    fn read(call_id: &str, path: &str) -> Result<PromptReply, PlaneError> {
        call("read_file", call_id, &format!(r#"{{"path":"{path}"}}"#))
    }

    /// A fake whose startup heartbeat finds nothing left over, with tasks 1 to 3 valid.
    fn fake() -> Fake {
        let mut f = Fake::default();
        f.beats.push_back(Ok(BeatAnswer::Idle));
        for n in 1..=3 {
            f.tasks.insert(n, Ok(signed(n, &format!("prompt-{n}"))));
        }
        f
    }

    fn config(persona: PersonaMode) -> DriverConfig {
        DriverConfig {
            home: HOME.into(),
            persona,
            budget: Budget {
                max_steps: 8,
                max_tool_calls_per_step: 2,
            },
            context: ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None).unwrap(),
        }
    }

    /// The first state, of nothing stopped, is read before the driver starts unless the fake
    /// is `unread`.
    fn driver(f: Fake, persona: PersonaMode) -> (TaskDriver<Fake, FakeClock>, Shared) {
        let w = Arc::clone(&f.w);
        let unread = f.unread;
        let d = TaskDriver::new(f, FakeClock(Arc::clone(&w)), config(persona));
        let sender = d.stops_handle();
        if !unread {
            sender.replace(state(1, vec![]));
        }
        w.lock().unwrap().shutdown = Some(d.shutdown_handle());
        w.lock().unwrap().stops = Some(sender);
        (d, w)
    }

    /// The deadline is polled first: `timeout` polls the driver as its timer fires, which
    /// would hide a wake the driver never got.
    async fn settle(d: &mut TaskDriver<Fake, FakeClock>) {
        tokio::select! {
            biased;
            () = tokio::time::sleep(Duration::from_secs(3)) => panic!("the driver did not settle"),
            () = d.run() => {}
        }
    }

    async fn run_with(f: Fake, persona: PersonaMode) -> (Vec<String>, Vec<DriverEvent>, Shared) {
        let (mut d, w) = driver(f, persona);
        settle(&mut d).await;
        let (log, events) = {
            let g = w.lock().unwrap();
            (g.log.clone(), g.events.clone())
        };
        (log, events, w)
    }

    async fn run(f: Fake) -> (Vec<String>, Vec<DriverEvent>) {
        let (log, events, _) = run_with(f, PersonaMode::Own).await;
        (log, events)
    }

    fn ended(n: u8, ending: Ending) -> DriverEvent {
        DriverEvent::Ended {
            task: Some(id(n)),
            ending,
        }
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn part() -> String {
        format!("{HOME}/{PART}")
    }

    /// From verification of a fresh task through `open`, persona found nowhere.
    fn fresh_start(n: u8) -> Vec<String> {
        let p = part();
        vec![
            "verify".into(),
            format!("cite t{n}"),
            format!("mkdir {p} true"),
            format!("mkdir {p}/tmp true"),
            format!("persona partition {PART}"),
            "persona home".into(),
            "persona etc".into(),
            format!("open {p}"),
        ]
    }

    fn tail() -> Vec<String> {
        strs(&["claim", "sleep 5", "uncite"])
    }

    fn user_text(t: &Turn) -> String {
        match t {
            Turn::User { content } => match &content[0] {
                ContentBlock::Text { text } => text.expose().to_string(),
                other => panic!("{other:?}"),
            },
            other => panic!("not a user turn: {other:?}"),
        }
    }

    fn reports(log: &[String]) -> Vec<String> {
        log.iter()
            .filter(|l| l.starts_with("report "))
            .cloned()
            .collect()
    }

    const _: fn(&Held) -> &Option<Zeroizing<String>> = |h| &h.answer;

    #[test]
    fn the_quiet_wait_and_heartbeat_period_are_the_rulings_values() {
        assert_eq!(UNDECODABLE_WAIT, Duration::from_secs(900 + 60 + 30));
        assert_eq!(HEARTBEAT_EVERY, Duration::from_secs(900 / 3));
        assert_eq!(POLL_EVERY, Duration::from_secs(5));
        assert_eq!(
            (BACKOFF_FIRST, BACKOFF_MAX),
            (Duration::from_secs(1), Duration::from_secs(60))
        );
    }

    #[test]
    fn every_verify_class_names_itself_in_the_fixed_refusal() {
        let all = [
            (VerifyClass::Agent, "agent"),
            (VerifyClass::Algorithm, "algorithm"),
            (VerifyClass::NotKernel, "not-kernel"),
            (VerifyClass::Key, "key"),
            (VerifyClass::Signature, "signature"),
            (VerifyClass::Encoding, "encoding"),
        ];
        for (class, name) in all {
            assert_eq!(
                refusal_report(class),
                format!("refused: this task's kernel signature did not verify ({name})")
            );
        }
    }

    #[test]
    fn every_stop_reason_has_its_own_class() {
        let all = [
            (StopReason::StepBudget, "step-budget"),
            (StopReason::TooManyToolCalls(3), "too-many-tool-calls"),
            (StopReason::FrameBound, "frame-bound"),
            (StopReason::PromptRefused, "prompt-refused"),
            (StopReason::PromptMalformed, "prompt-malformed"),
            (
                StopReason::ReplyUnusable(maknae_proto::ReplyDefect::Empty),
                "reply-unusable",
            ),
            (StopReason::EgressUnavailable, "egress-unavailable"),
            (StopReason::ContextBudget, "context-budget"),
            (StopReason::NothingPending, "nothing-pending"),
            (StopReason::Transport("x".into()), "transport"),
            (StopReason::Stopped, "stopped"),
        ];
        for (reason, class) in all {
            assert_eq!(stop_class(&reason), class);
        }
        assert_eq!(stop_report("step-budget"), "stopped: step-budget");
    }

    #[test]
    fn a_heartbeat_reads_only_the_follow_ups_not_yet_seen() {
        let mut seen = 2;
        let Beat::More(news) = read_beat(follow_ups(1, &["a", "b", "c"]), &mut seen) else {
            panic!()
        };
        assert_eq!(news.items, vec![st("b"), st("c")]);
        assert_eq!(seen, 4);
        let Beat::More(news) = read_beat(follow_ups(4, &[]), &mut seen) else {
            panic!()
        };
        assert!(news.items.is_empty() && news.addendum.is_none());
        assert_eq!(seen, 4);
        assert!(matches!(
            read_beat(Ok(BeatAnswer::State(view(TaskState::Working))), &mut seen),
            Beat::More(v) if v.items.is_empty() && v.addendum.is_none()
        ));
        assert!(matches!(
            read_beat(Ok(BeatAnswer::State(view(TaskState::Held))), &mut seen),
            Beat::Held
        ));
        for s in [TaskState::Queued, TaskState::Reported, TaskState::Closed] {
            assert!(matches!(
                read_beat(Ok(BeatAnswer::State(view(s))), &mut seen),
                Beat::Gone
            ));
        }
        assert!(matches!(
            read_beat(Ok(BeatAnswer::Idle), &mut seen),
            Beat::Gone
        ));
        assert!(matches!(
            read_beat(Ok(BeatAnswer::Refused(refused())), &mut seen),
            Beat::Refused
        ));
        assert!(matches!(
            read_beat(Err("reset".into()), &mut seen),
            Beat::Lost
        ));
        assert_eq!(seen, 4);
    }

    #[test]
    fn backoff_doubles_from_one_second_to_a_minute() {
        let mut b = Backoff(BACKOFF_FIRST);
        let got: Vec<u64> = (0..9).map(|_| b.next().as_secs()).collect();
        assert_eq!(got, vec![1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    #[tokio::test]
    async fn startup_sends_one_uncited_heartbeat_before_the_first_claim() {
        let (log, _) = run(fake()).await;
        assert_eq!(log, strs(&["beat 0", "claim", "sleep 5", "uncite"]));
    }

    #[tokio::test]
    async fn a_startup_heartbeat_that_is_not_answered_is_retried_before_any_claim() {
        let f = Fake {
            beats: VecDeque::from([
                Ok(BeatAnswer::Refused(refused())),
                Err("reset".into()),
                Ok(BeatAnswer::Idle),
            ]),
            ..Fake::default()
        };
        let (log, _) = run(f).await;
        assert_eq!(
            log,
            strs(&[
                "beat 0", "sleep 5", "beat 0", "sleep 1", "beat 0", "claim", "sleep 5", "uncite"
            ])
        );
    }

    #[tokio::test]
    async fn idle_polls_every_five_seconds_and_does_nothing_else_on_idle_or_refused() {
        let mut f = fake();
        f.claims = VecDeque::from([
            Ok(ClaimAnswer::Idle),
            Ok(ClaimAnswer::Refused(refused())),
            Err("reset".into()),
            Err("reset".into()),
            Ok(ClaimAnswer::Idle),
            Err("reset".into()),
        ]);
        let (log, events) = run(f).await;
        assert_eq!(
            log,
            strs(&[
                "beat 0", "claim", "sleep 5", "claim", "sleep 5", "claim", "sleep 1", "claim",
                "sleep 2", "claim", "sleep 5", "claim", "sleep 1", "claim", "sleep 5", "uncite"
            ])
        );
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn a_refused_claim_is_retried_at_the_next_poll_and_never_verified_closed_or_reported() {
        let mut f = fake();
        f.claims = VecDeque::from([Ok(ClaimAnswer::Refused(refused())), delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _) = run(f).await;
        assert_eq!(&log[..4], &strs(&["beat 0", "claim", "sleep 5", "claim"]));
        assert_eq!(log.iter().filter(|l| *l == "verify").count(), 1);
        assert_eq!(reports(&log), strs(&["report a1"]));
    }

    #[tokio::test]
    async fn a_delivered_task_is_cited_before_its_partition_is_made_and_runs_in_it() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _, w) = run_with(f, PersonaMode::Own).await;
        assert_eq!(&log[..2], &strs(&["beat 0", "claim"]));
        assert_eq!(&log[2..10], &fresh_start(1)[..]);
        assert_eq!(log[10], "prompt 1");
        assert_eq!(
            user_text(&w.lock().unwrap().sent[0][0]),
            "Working directory: /home/hobi/tasks/users/1000\n\nprompt-1"
        );
    }

    #[tokio::test]
    async fn ending_1_an_answer_is_reported_after_an_uncited_heartbeat_then_uncited() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("answer-629-sentinel")]);
        let (log, events) = run(f).await;
        let mut want = strs(&["beat 0", "claim"]);
        want.extend(fresh_start(1));
        want.extend(strs(&[
            "prompt 1",
            "beat 0",
            "report answer-629-sentinel",
            "uncite",
        ]));
        want.push(format!("close {CONV}"));
        want.extend(tail());
        assert_eq!(log, want);
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn an_existing_partition_is_made_again_without_error_and_the_next_task_runs_in_it() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.mkdirs = VecDeque::from([
            WriteOutcome::Applied(None),
            WriteOutcome::Applied(None),
            WriteOutcome::Applied(None),
            WriteOutcome::Applied(Some([0; 7])),
        ]);
        f.replies = VecDeque::from([answer("a1"), answer("a2")]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report a1", "report a2"]));
        assert_eq!(log.iter().filter(|l| l.starts_with("mkdir")).count(), 4);
        assert_eq!(
            events,
            vec![ended(1, Ending::Answered), ended(2, Ending::Answered)]
        );
    }

    #[tokio::test]
    async fn a_partition_that_cannot_be_made_is_reported_stopped_and_never_reaches_the_model() {
        for (outcome, mkdirs) in [
            (WriteOutcome::Unavailable, 1),
            (WriteOutcome::Unknown, 1),
            (WriteOutcome::Stale, 1),
            (WriteOutcome::NotSent, 1),
            (
                WriteOutcome::Protected(crate::plane::ProtectedBy {
                    list: "l".into(),
                    entry: "e".into(),
                }),
                1,
            ),
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.mkdirs = VecDeque::from([outcome.clone()]);
            let (log, events) = run(f).await;
            assert_eq!(
                log.iter().filter(|l| l.starts_with("mkdir")).count(),
                mkdirs
            );
            assert_eq!(
                reports(&log),
                strs(&["report stopped: partition-unavailable"]),
                "{outcome:?}"
            );
            assert!(!log.iter().any(|l| l.starts_with("open")
                || l.starts_with("prompt")
                || l.starts_with("persona")));
            assert_eq!(
                events,
                vec![ended(1, Ending::Stopped(PARTITION_UNAVAILABLE))]
            );
        }
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.mkdirs = VecDeque::from([WriteOutcome::Applied(None), WriteOutcome::Unavailable]);
        let (log, _) = run(f).await;
        assert_eq!(log.iter().filter(|l| l.starts_with("mkdir")).count(), 2);
        assert_eq!(
            reports(&log),
            strs(&["report stopped: partition-unavailable"])
        );
    }

    #[tokio::test]
    async fn a_partition_that_is_not_relative_and_canonical_is_never_made() {
        for bad in [
            "",
            "/etc",
            "tasks/../../etc",
            "tasks//users",
            "tasks/./u",
            "tasks/users/",
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, bad)]);
            let (log, _) = run(f).await;
            assert!(!log.iter().any(|l| l.starts_with("mkdir")), "{bad}");
            assert_eq!(
                reports(&log),
                strs(&["report stopped: partition-unavailable"]),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn an_admin_persona_is_read_only_from_etc() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.personas
            .insert("etc".into(), Ok(Some(st("You are hobi."))));
        f.personas
            .insert("home".into(), Ok(Some(st("home persona"))));
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _, w) = run_with(f, PersonaMode::Admin).await;
        let reads: Vec<_> = log
            .iter()
            .filter(|l| l.starts_with("persona"))
            .cloned()
            .collect();
        assert_eq!(reads, strs(&["persona etc"]));
        assert_eq!(
            user_text(&w.lock().unwrap().sent[0][0]),
            "Working directory: /home/hobi/tasks/users/1000\n\nYou are hobi.\n\nprompt-1"
        );
    }

    #[tokio::test]
    async fn a_self_persona_is_the_partitions_then_the_homes_then_etc() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.personas
            .insert("home".into(), Ok(Some(st("home persona"))));
        f.personas.insert("etc".into(), Ok(Some(st("etc persona"))));
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _, w) = run_with(f, PersonaMode::Own).await;
        let reads: Vec<_> = log
            .iter()
            .filter(|l| l.starts_with("persona"))
            .cloned()
            .collect();
        assert_eq!(
            reads,
            strs(&["persona partition tasks/users/1000", "persona home"])
        );
        assert_eq!(
            user_text(&w.lock().unwrap().sent[0][0]),
            "Working directory: /home/hobi/tasks/users/1000\n\nhome persona\n\nprompt-1"
        );

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.personas.insert(
            format!("partition {PART}"),
            Ok(Some(st("partition persona"))),
        );
        f.replies = VecDeque::from([answer("a1")]);
        let (_, _, w) = run_with(f, PersonaMode::Own).await;
        assert_eq!(
            user_text(&w.lock().unwrap().sent[0][0]),
            "Working directory: /home/hobi/tasks/users/1000\n\npartition persona\n\nprompt-1"
        );
    }

    #[tokio::test]
    async fn a_sub_tasks_first_turn_names_the_agent_that_gave_it() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        let mut sub = signed(1, "sentinel-609-sub");
        sub.task.tasker = Tasker::Agent {
            agent: "suga".into(),
            uid: 2002,
        };
        sub.task.parent = Some(id(9));
        f.tasks.insert(1, Ok(sub));
        f.personas
            .insert("etc".into(), Ok(Some(st("You are hobi."))));
        f.replies = VecDeque::from([answer("a1")]);
        let (_, _, w) = run_with(f, PersonaMode::Admin).await;
        assert_eq!(
            user_text(&w.lock().unwrap().sent[0][0]),
            "Working directory: /home/hobi/tasks/users/1000\n\nYou are hobi.\n\nTask from agent suga:\n\nsentinel-609-sub"
        );
    }

    #[tokio::test]
    async fn a_persona_is_never_read_from_another_taskers_partition() {
        let mut f = fake();
        f.claims = VecDeque::from([
            delivered(1, "tasks/users/1000"),
            delivered(2, "tasks/agents/suga"),
        ]);
        f.personas.insert(
            "partition tasks/users/1000".into(),
            Ok(Some(st("user-1000-persona"))),
        );
        f.replies = VecDeque::from([answer("a1"), answer("a2")]);
        let (log, _, w) = run_with(f, PersonaMode::Own).await;
        let reads: Vec<_> = log
            .iter()
            .filter(|l| l.starts_with("persona"))
            .cloned()
            .collect();
        assert_eq!(
            reads,
            strs(&[
                "persona partition tasks/users/1000",
                "persona partition tasks/agents/suga",
                "persona home",
                "persona etc"
            ])
        );
        let w = w.lock().unwrap();
        assert_eq!(
            user_text(&w.sent[1][0]),
            "Working directory: /home/hobi/tasks/agents/suga\n\nprompt-2"
        );
    }

    #[tokio::test]
    async fn a_persona_that_cannot_be_read_is_reported_stopped_not_skipped() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.personas.insert("home".into(), Err("mode 0666".into()));
        let (log, events) = run(f).await;
        assert!(!log
            .iter()
            .any(|l| l.starts_with("open") || l == "persona etc"));
        assert_eq!(
            reports(&log),
            strs(&["report stopped: persona-unavailable"])
        );
        assert_eq!(events, vec![ended(1, Ending::Stopped(PERSONA_UNAVAILABLE))]);
    }

    #[tokio::test]
    async fn the_heartbeat_is_sent_when_five_minutes_of_wall_time_have_passed_checked_after_every_step(
    ) {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.step_cost = Duration::from_secs(120);
        f.replies = (1..=5)
            .map(|i| read(&format!("c{i}"), &format!("/w/{i}")))
            .chain([answer("a1")])
            .collect();
        let (log, _) = run(f).await;
        let after_open = log.iter().position(|l| l.starts_with("open")).unwrap();
        let steps: Vec<&str> = log[after_open + 1..]
            .iter()
            .map(String::as_str)
            .filter(|l| l.starts_with("prompt") || l.starts_with("beat"))
            .collect();
        assert_eq!(
            steps,
            vec![
                "prompt 1",
                "prompt 3",
                "prompt 5",
                "beat 0",
                "prompt 7",
                "prompt 9",
                "prompt 11",
                "beat 0"
            ]
        );
    }

    fn task_agent_call() -> Result<PromptReply, PlaneError> {
        call(
            "task_agent",
            "t1",
            r#"{"agent":"jin","prompt":"sentinel-609-driver"}"#,
        )
    }

    #[tokio::test]
    async fn the_loops_list_and_delete_reach_the_plane_and_its_diagnostics_the_driver() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([
            call("list_directory", "l1", r#"{"path":"/w/a"}"#),
            call("delete_path", "d1", r#"{"path":"/w/b","recursive":true}"#),
            answer("a1"),
        ]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "list /w/a").unwrap();
        assert!(log[at..].iter().any(|l| l == "delete /w/b true"), "{log:?}");
        assert!(events.contains(&DriverEvent::Loop(LoopEvent::Diagnostic(
            "listed /w/a".into()
        ))));
    }

    #[tokio::test]
    async fn the_loops_plane_opens_and_closes_on_the_drivers_plane() {
        let (mut f, w) = (fake(), Shared::default());
        f.w = w.clone();
        let mut clock = FakeClock(w.clone());
        let shutdown = AtomicBool::new(false);
        let mut tool = Tool {
            plane: &mut f,
            clock: &mut clock,
            shutdown: &shutdown,
            cwd: HOME,
            bindings: &mut Bound::of(vec![]),
        };
        let id = tool
            .open(Path::new(HOME), &Default::default())
            .await
            .unwrap()
            .id;
        assert!(tool.close(&id).await.is_ok());
        assert_eq!(
            w.lock().unwrap().log,
            strs(&[&format!("open {HOME}"), &format!("close {CONV}")])
        );
    }

    #[test]
    fn a_first_turn_is_allocated_once_at_its_exact_length() {
        let persona = secret("persona-609");
        for (p, from) in [
            (None, None),
            (Some(&persona), None),
            (Some(&persona), Some("hobi")),
        ] {
            let t = first_turn(p, from, "prompt-609");
            assert_eq!(t.capacity(), t.len(), "{from:?}");
        }
    }

    fn tool_text(t: &Turn) -> String {
        match t {
            Turn::Tool { content, .. } => match &content[0] {
                ContentBlock::Text { text } => text.expose().to_string(),
                other => panic!("{other:?}"),
            },
            other => panic!("not a tool turn: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_sub_task_is_submitted_with_only_the_bindings_its_parent_holds() {
        use maknae_forge::ForgeProvider;
        use maknae_proto::{GitBinding, GitRef};
        let held = |base: &str, change| {
            Binding::Git(GitBinding {
                server: "github.com".into(),
                base: base.into(),
                head: None,
                change,
            })
        };
        let github = Some(vec![Forge {
            host: "github.com".into(),
            provider: ForgeProvider::Github,
        }]);
        let asked = r#"{"agent":"jin","prompt":"see https://github.com/o/held/pull/3 and https://github.com/o/other/pull/4 and https://github.com/o/repo"}"#;
        let want = vec![BindingRequest::Git(GitRef {
            server: "github.com".into(),
            base: "o/held".into(),
            change: Some(3),
        })];
        for (parent, forges, sent) in [
            (
                vec![held("o/held", Some(3)), held("o/unasked", None)],
                github.clone(),
                want,
            ),
            (vec![], github.clone(), vec![]),
            (vec![held("o/held", Some(3))], None, vec![]),
        ] {
            let mut f = fake();
            let mut task = signed(1, "prompt-1");
            task.task.bindings = parent;
            f.tasks.insert(1, Ok(task));
            f.forges = forges;
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.replies = VecDeque::from([call("task_agent", "t1", asked), answer("a1")]);
            let (_, _, w) = run_with(f, PersonaMode::Own).await;
            assert_eq!(w.lock().unwrap().submitted, [sent]);
        }
    }

    #[tokio::test]
    async fn an_added_binding_reaches_a_sub_task_only_once_its_addendum_verifies() {
        use maknae_forge::ForgeProvider;
        use maknae_proto::{
            AgentReach, BindingReach, EmptyReason, GitBinding, GitReach, GitRef, SideReach,
            TaskerBasis,
        };
        let bound = |base: &str, change| {
            Binding::Git(GitBinding {
                server: "github.com".into(),
                base: base.into(),
                head: None,
                change,
            })
        };
        let reach = BindingReach::Git(GitReach {
            tasker: SideReach::EMPTY,
            basis: TaskerBasis::Token,
            agent: AgentReach::NoForgeCredential,
            why: Some(EmptyReason::NoForgeCredential),
        });
        let added = SignedAddendum {
            addendum: TaskAddendum::new(id(1), 1, vec![bound("o/added", Some(5))], vec![reach])
                .unwrap(),
            signature: signed(1, "p").signature,
        };
        let asked = r#"{"agent":"jin","prompt":"see https://github.com/o/held/pull/3 and https://github.com/o/added/pull/5"}"#;
        let request = |base: &str, change| {
            BindingRequest::Git(GitRef {
                server: "github.com".into(),
                base: base.into(),
                change: Some(change),
            })
        };
        for (verified, sent, refused) in [
            (
                Ok(added.clone()),
                vec![request("o/held", 3), request("o/added", 5)],
                0,
            ),
            (Err(VerifyClass::Task), vec![request("o/held", 3)], 1),
        ] {
            let mut f = fake();
            let mut task = signed(1, "prompt-1");
            task.task.bindings = vec![bound("o/held", Some(3))];
            f.tasks.insert(1, Ok(task));
            f.addenda.insert(9, verified);
            f.forges = Some(vec![Forge {
                host: "github.com".into(),
                provider: ForgeProvider::Github,
            }]);
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.beats = VecDeque::from([
                Ok(BeatAnswer::Idle),
                Ok(BeatAnswer::FollowUps {
                    task: id(1),
                    from: 0,
                    items: vec![st("also o/added")],
                    addendum: Some(Bytes::new(Zeroizing::new(vec![9]))),
                }),
            ]);
            f.replies =
                VecDeque::from([answer("a1"), call("task_agent", "t1", asked), answer("a2")]);
            let (log, events, w) = run_with(f, PersonaMode::Own).await;
            assert_eq!(w.lock().unwrap().submitted, [sent]);
            let at = |line: &str| log.iter().position(|l| l == line).unwrap();
            assert!(at("verify addendum t1") < at("submit jin"), "{log:?}");
            let noted = events
                .iter()
                .filter(|e| {
                    matches!(
                        e,
                        DriverEvent::AddendumRefused {
                            class: VerifyClass::Task,
                            ..
                        }
                    )
                })
                .count();
            assert_eq!(noted, refused);
        }
    }

    #[tokio::test]
    async fn a_refused_addendum_is_asked_for_again_without_repeating_its_follow_up() {
        use maknae_proto::{
            AgentReach, BindingReach, EmptyReason, GitBinding, GitReach, SideReach, TaskerBasis,
        };
        let binding = Binding::Git(GitBinding {
            server: "github.com".into(),
            base: "o/added".into(),
            head: None,
            change: Some(5),
        });
        let reach = BindingReach::Git(GitReach {
            tasker: SideReach::EMPTY,
            basis: TaskerBasis::Token,
            agent: AgentReach::NoForgeCredential,
            why: Some(EmptyReason::NoForgeCredential),
        });
        let added = SignedAddendum {
            addendum: TaskAddendum::new(id(1), 1, vec![binding], vec![reach]).unwrap(),
            signature: signed(1, "p").signature,
        };
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.step_cost = HEARTBEAT_EVERY;
        f.addenda.insert(9, Err(VerifyClass::Task));
        f.addenda.insert(8, Ok(added));
        let beat = |byte: u8| {
            Ok(BeatAnswer::FollowUps {
                task: id(1),
                from: 0,
                items: vec![st("addendum-follow-up-sentinel")],
                addendum: Some(Bytes::new(Zeroizing::new(vec![byte]))),
            })
        };
        f.beats.extend([beat(9), beat(8)]);
        f.replies = VecDeque::from([
            read("c1", "/w/a"),
            read("c2", "/w/b"),
            read("c3", "/w/c"),
            answer("a1"),
        ]);
        let (log, events, w) = run_with(f, PersonaMode::Own).await;
        let beats: Vec<_> = log
            .iter()
            .filter(|l| l.starts_with("beat"))
            .cloned()
            .collect();
        assert_eq!(
            beats[..4],
            strs(&["beat 0", "beat 0", "beat 0", "beat 1"]),
            "{log:?}"
        );
        let w = w.lock().unwrap();
        let last = w.sent.last().unwrap();
        let shown = last
            .iter()
            .filter(|t| matches!(t, Turn::User { .. }))
            .filter(|t| user_text(t) == "addendum-follow-up-sentinel")
            .count();
        assert_eq!(shown, 1);
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, DriverEvent::AddendumRefused { .. }))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn task_agent_runs_on_the_drivers_plane_and_clock() {
        for (accept, said) in [
            (false, crate::render::NOT_ACCEPTED),
            (true, crate::render::WAIT_ENDED),
        ] {
            let mut f = fake();
            f.accept_subs = accept;
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.replies = VecDeque::from([task_agent_call(), answer("a1")]);
            let (log, _, w) = run_with(f, PersonaMode::Own).await;
            let w = w.lock().unwrap();
            assert!(tool_text(&w.sent[1][2]).starts_with(&format!("{said}\n\n")));
            let at = log.iter().position(|l| l == "submit jin").unwrap();
            let waited: Vec<&str> = log[at + 1..].iter().take(2).map(String::as_str).collect();
            match accept {
                true => assert_eq!(waited, ["sleep 5", "sub status"]),
                false => assert_ne!(waited.first(), Some(&"sleep 5")),
            }
        }
    }

    #[tokio::test]
    async fn a_follow_up_appended_mid_task_follows_the_tool_turns() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.step_cost = HEARTBEAT_EVERY;
        f.beats
            .push_back(follow_ups(0, &["follow-up-629-sentinel"]));
        f.replies = VecDeque::from([read("c1", "/w/a"), answer("a1")]);
        let (log, _, w) = run_with(f, PersonaMode::Own).await;
        let w = w.lock().unwrap();
        let second = &w.sent[1];
        assert_eq!(second.len(), 4);
        assert!(matches!(&second[2], Turn::Tool { call_id, .. } if call_id == "c1"));
        assert_eq!(user_text(&second[3]), "follow-up-629-sentinel");
        let beats: Vec<_> = log
            .iter()
            .filter(|l| l.starts_with("beat"))
            .cloned()
            .collect();
        assert_eq!(beats, strs(&["beat 0", "beat 0", "beat 1"]));
    }

    #[tokio::test]
    async fn a_held_answer_mid_step_stops_work_with_no_report_and_closes_its_conversation() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.step_cost = HEARTBEAT_EVERY;
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Held))));
        f.replies = VecDeque::from([read("c1", "/w/a"), read("c2", "/w/b")]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "read /w/a").unwrap();
        let mut want = strs(&["read /w/a", "beat 0", "uncite", &format!("close {CONV}")]);
        want.extend(tail());
        assert_eq!(&log[at..], &want[..]);
        assert!(reports(&log).is_empty());
        assert_eq!(events, vec![ended(1, Ending::Held)]);
    }

    #[tokio::test]
    async fn a_closed_or_idle_answer_mid_step_stops_work_with_no_report() {
        for answer_ in [
            Ok(BeatAnswer::State(view(TaskState::Closed))),
            Ok(BeatAnswer::State(view(TaskState::Reported))),
            Ok(BeatAnswer::Idle),
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.step_cost = HEARTBEAT_EVERY;
            f.beats.push_back(answer_);
            f.replies = VecDeque::from([read("c1", "/w/a"), read("c2", "/w/b")]);
            let (log, events) = run(f).await;
            assert!(reports(&log).is_empty());
            assert!(!log.iter().any(|l| l == "read /w/b"));
            assert_eq!(events, vec![ended(1, Ending::Gone)]);
        }
    }

    #[tokio::test]
    async fn a_refused_heartbeat_mid_task_continues_and_beats_again_at_the_next_step() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.step_cost = HEARTBEAT_EVERY / 2;
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.beats.push_back(Err("reset".into()));
        f.replies = ["/w/a", "/w/b", "/w/c", "/w/d", "/w/e"]
            .iter()
            .enumerate()
            .map(|(i, p)| read(&format!("c{i}"), p))
            .chain([answer("a1")])
            .collect();
        let (log, events) = run(f).await;
        let after_open = log.iter().position(|l| l.starts_with("open")).unwrap();
        let steps: Vec<&str> = log[after_open + 1..]
            .iter()
            .map(String::as_str)
            .filter(|l| l.starts_with("read") || l.starts_with("beat"))
            .collect();
        assert_eq!(
            steps,
            vec![
                "read /w/a",
                "read /w/b",
                "beat 0",
                "read /w/c",
                "beat 0",
                "read /w/d",
                "beat 0",
                "read /w/e",
                "beat 0"
            ]
        );
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn follow_ups_at_the_done_heartbeat_are_folded_in_and_the_session_continues() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats.push_back(follow_ups(0, &["more-629"]));
        f.replies = VecDeque::from([answer("first"), answer("second")]);
        let (log, events, w) = run_with(f, PersonaMode::Own).await;
        assert_eq!(reports(&log), strs(&["report second"]));
        assert_eq!(log.iter().filter(|l| l.starts_with("open")).count(), 1);
        let w = w.lock().unwrap();
        assert_eq!(user_text(&w.sent[1][2]), "more-629");
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn a_refused_answer_is_followed_once_by_the_content_free_report_refused() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), Err("reset".into())]);
        f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
        f.beats
            .extend([follow_ups(0, &[]), Err("reset".into()), follow_ups(0, &[])]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        let mut want = strs(&[
            "prompt 1",
            "beat 0",
            "report a1",
            "beat 0",
            "sleep 1",
            "beat 0",
            "report stopped: report refused",
            "uncite",
        ]);
        want.push(format!("close {CONV}"));
        want.extend(strs(&["claim", "sleep 1"]));
        want.extend(tail());
        assert_eq!(&log[at..], &want[..]);
        assert_eq!(events, vec![ended(1, Ending::Stopped(REPORT_REFUSED))]);
    }

    #[tokio::test]
    async fn a_lost_answer_report_is_not_resent_either() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([Err("reset".into())]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _) = run(f).await;
        assert_eq!(
            reports(&log),
            strs(&["report a1", "report stopped: report refused"])
        );
    }

    #[tokio::test]
    async fn a_fixed_report_refused_while_the_task_is_working_goes_quiet_for_the_lease() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([
            Ok(ReportOutcome::Refused(refused())),
            Ok(ReportOutcome::Refused(refused())),
        ]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        let at = log
            .iter()
            .position(|l| l == "report stopped: report refused")
            .unwrap();
        let mut want = strs(&[
            "report stopped: report refused",
            "beat 0",
            "uncite",
            "sleep 990",
            &format!("close {CONV}"),
        ]);
        want.extend(tail());
        assert_eq!(&log[at..], &want[..]);
        assert_eq!(events, vec![ended(1, Ending::Unsendable)]);

        for fixed in [Err(Unverified::Failed {
            task: id(9),
            class: VerifyClass::Key,
        })] {
            let mut f = fake();
            f.tasks.insert(9, fixed);
            f.claims = VecDeque::from([delivered(9, PART)]);
            f.reports = VecDeque::from([Err("reset".into())]);
            let (log, events) = run(f).await;
            let mut want = strs(&[
                "beat 0",
                "claim",
                "verify",
                "cite t9",
                "report refused: this task's kernel signature did not verify (key)",
                "beat 0",
                "uncite",
                "sleep 990",
            ]);
            want.extend(tail());
            assert_eq!(log, want);
            assert_eq!(events, vec![ended(9, Ending::Unsendable)]);
        }
    }

    #[tokio::test]
    async fn a_reconnect_backs_off_to_at_most_a_minute() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats
            .extend((0..9).map(|_| Err::<BeatAnswer, String>("reset".into())));
        f.replies = VecDeque::from([Err(PlaneError::Transport("x".into())), answer("a1")]);
        let (log, _) = run(f).await;
        let sleeps: Vec<u64> = log
            .iter()
            .filter_map(|l| l.strip_prefix("sleep "))
            .map(|n| n.parse().unwrap())
            .collect();
        assert_eq!(sleeps, vec![1, 2, 4, 8, 16, 32, 60, 60, 60, 60, 5]);
    }

    #[tokio::test]
    async fn a_task_whose_connection_keeps_failing_is_resumed_at_most_three_times() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = (0..4)
            .map(|_| Err(PlaneError::Transport("ended".into())))
            .collect();
        let (log, events) = run(f).await;
        assert_eq!(log.iter().filter(|l| l.starts_with("prompt")).count(), 4);
        assert_eq!(reports(&log), strs(&["report stopped: transport"]));
        assert_eq!(events, vec![ended(1, Ending::Stopped("transport"))]);
    }

    #[tokio::test]
    async fn a_resume_through_the_claim_counts_against_the_same_bound() {
        let mut f = fake();
        f.claims = (0..4).map(|_| delivered(1, PART)).collect();
        f.beats
            .extend((0..4).map(|_| Ok(BeatAnswer::Refused(refused()))));
        f.replies = (0..4)
            .map(|_| Err(PlaneError::Transport("ended".into())))
            .collect();
        let (log, _) = run(f).await;
        assert_eq!(log.iter().filter(|l| l.starts_with("prompt")).count(), 4);
        assert_eq!(reports(&log), strs(&["report stopped: transport"]));
    }

    #[tokio::test]
    async fn the_conversation_is_closed_uncited_after_a_report_or_when_the_task_is_gone() {
        let close = format!("close {CONV}");
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _) = run(f).await;
        let at = log.iter().position(|l| l == "report a1").unwrap();
        assert_eq!(log[at + 1..at + 3], [String::from("uncite"), close.clone()]);

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([Err(PlaneError::Refused)]);
        let (log, _) = run(f).await;
        let at = log.iter().position(|l| l.starts_with("report")).unwrap();
        assert_eq!(log[at + 1..at + 3], [String::from("uncite"), close.clone()]);

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats.push_back(Ok(BeatAnswer::Idle));
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        assert_eq!(log[at + 1..at + 4], strs(&["beat 0", "uncite", &close])[..]);
    }

    #[tokio::test]
    async fn a_refused_close_is_noted_and_retried_and_the_next_claim_still_follows() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.close_error = Some(PlaneError::Refused);
        f.replies = VecDeque::from([answer("a1"), answer("a2")]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report a1", "report a2"]));
        assert_eq!(log.iter().filter(|l| l.starts_with("close")).count(), 3);
        assert_eq!(
            events,
            vec![ended(1, Ending::Answered), ended(2, Ending::Answered)]
        );
    }

    #[tokio::test]
    async fn a_held_task_closes_its_conversation_and_a_resumed_one_keeps_it() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Held))));
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _) = run(f).await;
        assert_eq!(closes(&log).len(), 1);

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.step_cost = HEARTBEAT_EVERY;
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Held))));
        f.replies = VecDeque::from([read("c1", "/w/a")]);
        let (log, _) = run(f).await;
        assert_eq!(closes(&log).len(), 1);

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([Err(PlaneError::Transport("x".into())), answer("a1")]);
        let (log, _) = run(f).await;
        let closes: Vec<usize> = log
            .iter()
            .enumerate()
            .filter(|(_, l)| l.starts_with("close"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(closes.len(), 1);
        assert!(closes[0] > log.iter().position(|l| l == "report a1").unwrap());
    }

    #[tokio::test]
    async fn an_idle_claim_keeps_the_restart_mark_so_the_marked_task_is_never_rerun() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.claims = VecDeque::from([
            Ok(ClaimAnswer::Idle),
            Ok(ClaimAnswer::Idle),
            delivered(1, PART),
        ]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report stopped: agent restarted"]));
        assert!(!log.iter().any(|l| l.starts_with("prompt")), "{log:?}");
        assert_eq!(events, vec![ended(1, Ending::Restarted)]);

        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.tasks.insert(9, Err(Unverified::Undecodable));
        f.claims = VecDeque::from([delivered(9, PART), delivered(1, PART)]);
        let (_, events) = run(f).await;
        assert_eq!(
            events,
            vec![
                DriverEvent::Ended {
                    task: None,
                    ending: Ending::Undecodable
                },
                ended(1, Ending::Restarted)
            ]
        );
    }

    #[tokio::test]
    async fn the_restart_mark_names_one_task_and_a_different_one_after_it_is_worked_fresh() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(2, Ok(signed(2, "prompt-2")));
        f.claims = VecDeque::from([Ok(ClaimAnswer::Refused(refused())), delivered(2, PART)]);
        f.replies = VecDeque::from([answer("a2")]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report a2"]));
        assert_eq!(events, vec![ended(2, Ending::Answered)]);

        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.claims = VecDeque::from([Ok(ClaimAnswer::Refused(refused())), delivered(1, PART)]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report stopped: agent restarted"]));
        assert_eq!(events, vec![ended(1, Ending::Restarted)]);

        let mut f = Fake::default();
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Working))));
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.claims = VecDeque::from([delivered(1, PART)]);
        let (_, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Restarted)]);
    }

    fn lapsed(w: &Shared) -> Duration {
        let w = w.lock().unwrap();
        w.quiet_at.expect("went quiet") - w.first_lost.expect("a reply was lost")
    }

    fn after_quiet(log: &[String]) -> Vec<String> {
        let at = log
            .iter()
            .position(|l| l == "sleep 990")
            .expect("went quiet");
        log[at + 1..].to_vec()
    }

    fn lapses_within_one_backoff(d: Duration) {
        assert!(d >= CLAIM_LEASE && d < CLAIM_LEASE + BACKOFF_MAX, "{d:?}");
    }

    #[tokio::test]
    async fn a_startup_heartbeat_whose_replies_are_lost_goes_quiet_after_the_lease() {
        let f = Fake {
            lose_beats: true,
            ..Fake::default()
        };
        let (mut d, w) = driver(f, PersonaMode::Own);
        w.lock().unwrap().stop_on_quiet = true;
        d.run().await;
        lapses_within_one_backoff(lapsed(&w));
        let log = w.lock().unwrap().log.clone();
        assert!(!log.iter().any(|l| l == "claim"), "{log:?}");
        assert_eq!(after_quiet(&log), strs(&["uncite"]));
    }

    #[tokio::test]
    async fn claims_whose_replies_are_lost_go_quiet_after_the_lease() {
        let f = Fake {
            lose_claims: true,
            ..fake()
        };
        let (mut d, w) = driver(f, PersonaMode::Own);
        w.lock().unwrap().stop_on_quiet = true;
        d.run().await;
        lapses_within_one_backoff(lapsed(&w));
        assert_eq!(after_quiet(&w.lock().unwrap().log), strs(&["uncite"]));
    }

    async fn lapses_mid_task(f: Fake) -> (Vec<String>, Vec<DriverEvent>, Duration) {
        let (mut d, w) = driver(f, PersonaMode::Own);
        w.lock().unwrap().stop_on_quiet = true;
        d.run().await;
        let (log, events) = {
            let g = w.lock().unwrap();
            (g.log.clone(), g.events.clone())
        };
        (log, events, lapsed(&w))
    }

    #[tokio::test]
    async fn every_in_task_loop_whose_replies_are_lost_uncites_and_goes_quiet_after_the_lease() {
        let done = Fake {
            claims: VecDeque::from([delivered(1, PART)]),
            replies: VecDeque::from([answer("a1")]),
            lose_beats: true,
            ..fake()
        };
        let mut report = Fake {
            claims: VecDeque::from([delivered(1, PART)]),
            replies: VecDeque::from([answer("a1")]),
            lose_beats: true,
            lose_reports: true,
            ..fake()
        };
        report.beats.push_back(follow_ups(0, &[]));
        let reconnect = Fake {
            claims: VecDeque::from([delivered(1, PART)]),
            replies: VecDeque::from([Err(PlaneError::Transport("x".into()))]),
            lose_beats: true,
            ..fake()
        };
        for (f, sent) in [
            (done, vec![]),
            (report, strs(&["report a1"])),
            (reconnect, vec![]),
        ] {
            let (log, events, lapsed) = lapses_mid_task(f).await;
            lapses_within_one_backoff(lapsed);
            assert_eq!(reports(&log), sent);
            assert_eq!(events, vec![ended(1, Ending::Unsendable)]);
            let at = log.iter().position(|l| l == "sleep 990").unwrap();
            assert_eq!(log[at - 1], "uncite");
            assert_eq!(after_quiet(&log), strs(&["uncite"]));
        }
    }

    #[tokio::test]
    async fn heartbeats_refused_mid_task_go_quiet_after_the_lease_as_lost_ones_do() {
        let f = Fake {
            claims: VecDeque::from([delivered(1, PART)]),
            replies: VecDeque::from([answer("a1")]),
            refuse_beats: true,
            ..fake()
        };
        let (log, events, lapsed) = lapses_mid_task(f).await;
        lapses_within_one_backoff(lapsed);
        assert!(reports(&log).is_empty(), "{log:?}");
        assert_eq!(events, vec![ended(1, Ending::Unsendable)]);
        assert_eq!(after_quiet(&log), strs(&["uncite"]));
    }

    #[tokio::test]
    async fn claims_refused_go_quiet_after_the_lease_as_lost_ones_do() {
        let f = Fake {
            refuse_claims: true,
            ..fake()
        };
        let (mut d, w) = driver(f, PersonaMode::Own);
        w.lock().unwrap().stop_on_quiet = true;
        d.run().await;
        lapses_within_one_backoff(lapsed(&w));
        assert_eq!(after_quiet(&w.lock().unwrap().log), strs(&["uncite"]));
    }

    #[tokio::test]
    async fn a_completed_step_is_progress_so_lost_beats_between_steps_never_lapse() {
        let f = Fake {
            claims: VecDeque::from([delivered(1, PART)]),
            replies: (0..7)
                .map(|n| read(&format!("c{n}"), "/w/a"))
                .chain([answer("a1")])
                .collect(),
            step_cost: HEARTBEAT_EVERY,
            lose_beats: true,
            ..fake()
        };
        let (log, events, _) = lapses_mid_task(f).await;
        assert_eq!(log.iter().filter(|l| l.starts_with("prompt")).count(), 8);
        let quiet = log.iter().position(|l| l == "sleep 990").unwrap();
        let last = log.iter().rposition(|l| l.starts_with("prompt")).unwrap();
        assert!(last < quiet);
        assert_eq!(events, vec![ended(1, Ending::Unsendable)]);
    }

    #[test]
    fn the_renewal_run_starts_at_its_first_unanswered_request_and_progress_ends_it() {
        let mut r = Renewal::default();
        let s = Duration::from_secs;
        assert!(!r.unanswered(s(10), s(11)));
        assert!(!r.unanswered(s(500), s(10) + CLAIM_LEASE - s(1)));
        assert!(r.unanswered(s(600), s(10) + CLAIM_LEASE));
        r.progressed();
        assert!(!r.unanswered(s(2000), s(2000) + CLAIM_LEASE - s(1)));
    }

    #[tokio::test]
    async fn a_refused_report_with_new_follow_ups_continues_the_session() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
        f.beats
            .extend([follow_ups(0, &[]), follow_ups(0, &["late-629"])]);
        f.replies = VecDeque::from([answer("a1"), answer("a2")]);
        let (log, _, w) = run_with(f, PersonaMode::Own).await;
        assert_eq!(reports(&log), strs(&["report a1", "report a2"]));
        assert_eq!(user_text(&w.lock().unwrap().sent[1][2]), "late-629");
    }

    #[tokio::test]
    async fn a_follow_up_accepted_after_the_last_heartbeat_is_folded_in_not_dropped() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
        f.beats
            .extend([follow_ups(0, &[]), follow_ups(0, &["between-629"])]);
        f.replies = VecDeque::from([answer("a1"), answer("a2")]);
        let (log, _, w) = run_with(f, PersonaMode::Own).await;
        assert_eq!(reports(&log), strs(&["report a1", "report a2"]));
        {
            let w = w.lock().unwrap();
            assert_eq!(user_text(&w.sent[1][2]), "between-629");
            assert_eq!(w.report_seen, vec![Some(0), Some(1)]);
        }

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([Err(PlaneError::Refused)]);
        let (_, _, w) = run_with(f, PersonaMode::Own).await;
        assert_eq!(w.lock().unwrap().report_seen, vec![None]);
    }

    #[tokio::test]
    async fn a_refused_report_then_idle_or_state_stops_without_reporting_again() {
        for (beat, ending) in [
            (Ok(BeatAnswer::Idle), Ending::Gone),
            (Ok(BeatAnswer::State(view(TaskState::Closed))), Ending::Gone),
            (Ok(BeatAnswer::State(view(TaskState::Held))), Ending::Held),
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
            f.beats.extend([follow_ups(0, &[]), beat]);
            f.replies = VecDeque::from([answer("a1")]);
            let (log, events) = run(f).await;
            assert_eq!(reports(&log), strs(&["report a1"]));
            let at = log.iter().position(|l| l == "report a1").unwrap();
            assert_eq!(log[at + 1..at + 3], strs(&["beat 0", "uncite"])[..]);
            assert_eq!(events, vec![ended(1, ending)]);
        }
    }

    #[tokio::test]
    async fn an_answer_too_large_to_report_is_reported_too_large_with_no_content() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::TooLarge)]);
        f.replies = VecDeque::from([answer("huge-629-sentinel")]);
        let (log, events) = run(f).await;
        assert_eq!(
            reports(&log),
            strs(&[
                "report huge-629-sentinel",
                "report stopped: report too large"
            ])
        );
        let at = log
            .iter()
            .position(|l| l == "report huge-629-sentinel")
            .unwrap();
        assert_eq!(log[at + 1], "report stopped: report too large");
        assert_eq!(events, vec![ended(1, Ending::Stopped(TOO_LARGE))]);
    }

    #[tokio::test]
    async fn a_fixed_report_that_does_not_fit_is_left_to_lapse_quietly() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::TooLarge), Ok(ReportOutcome::TooLarge)]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        let at = log
            .iter()
            .position(|l| l == "report stopped: report too large")
            .unwrap();
        assert_eq!(log[at + 1..at + 3], strs(&["uncite", "sleep 990"])[..]);
        assert_eq!(events, vec![ended(1, Ending::Unsendable)]);
    }

    #[tokio::test]
    async fn a_task_that_fails_verification_is_reported_refused_and_the_next_queued_task_follows() {
        let mut f = fake();
        f.tasks.insert(
            9,
            Err(Unverified::Failed {
                task: id(9),
                class: VerifyClass::Signature,
            }),
        );
        f.claims = VecDeque::from([delivered(9, PART), delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        let mut want = strs(&[
            "beat 0",
            "claim",
            "verify",
            "cite t9",
            "report refused: this task's kernel signature did not verify (signature)",
            "uncite",
            "claim",
        ]);
        want.extend(fresh_start(1));
        assert_eq!(&log[..want.len()], &want[..]);
        assert_eq!(log.iter().filter(|l| l.starts_with("mkdir")).count(), 2);
        assert_eq!(log.iter().filter(|l| l.starts_with("prompt")).count(), 1);
        assert_eq!(
            events,
            vec![
                ended(9, Ending::Unverified(VerifyClass::Signature)),
                ended(1, Ending::Answered)
            ]
        );
    }

    #[tokio::test]
    async fn ending_3_an_undecodable_delivery_goes_quiet_for_the_lease_and_a_sweep() {
        let mut f = fake();
        f.tasks.insert(7, Err(Unverified::Undecodable));
        f.claims = VecDeque::from([delivered(7, PART)]);
        let (log, events) = run(f).await;
        assert_eq!(
            log,
            strs(&[
                "beat 0",
                "claim",
                "verify",
                "sleep 990",
                "claim",
                "sleep 5",
                "uncite"
            ])
        );
        assert_eq!(
            events,
            vec![DriverEvent::Ended {
                task: None,
                ending: Ending::Undecodable
            }]
        );
    }

    #[tokio::test]
    async fn ending_4_a_stop_that_is_not_an_answer_is_reported_by_class_with_no_content() {
        for (err, class) in [
            (PlaneError::Refused, "prompt-refused"),
            (
                PlaneError::Declined {
                    code: ProtoErrCode::Unauthorized,
                    reason: "secret-reason".into(),
                },
                "prompt-refused",
            ),
            (PlaneError::Malformed, "prompt-malformed"),
            (PlaneError::Unavailable, "egress-unavailable"),
            (PlaneError::FrameTooLarge, "frame-bound"),
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.replies = VecDeque::from([Err(err)]);
            let (log, events) = run(f).await;
            let at = log.iter().position(|l| l == "prompt 1").unwrap();
            let mut want = vec![
                format!("report stopped: {class}"),
                "uncite".into(),
                format!("close {CONV}"),
            ];
            want.extend(tail());
            assert_eq!(&log[at + 1..], &want[..]);
            assert_eq!(
                events,
                vec![ended(1, Ending::Stopped(stop_class_static(class)))]
            );
        }
    }

    #[tokio::test]
    async fn a_reply_unusable_stop_reports_its_closed_reason_to_the_tasker() {
        let d = maknae_proto::ReplyDefect::ProviderAuth;
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([Err(PlaneError::ReplyUnusable(d))]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        let text = reply_unusable_report(d);
        assert_eq!(
            text,
            "stopped: reply-unusable: provider-auth: the provider refused the agent's key, or its access to the agent's model: ask the agent's administrator to check the agent's provider key and model"
        );
        let mut want = vec![
            format!("report {text}"),
            "uncite".into(),
            format!("close {CONV}"),
        ];
        want.extend(tail());
        assert_eq!(&log[at + 1..], &want[..]);
        assert_eq!(events, vec![ended(1, Ending::Stopped("reply-unusable"))]);
    }

    #[test]
    fn reply_unusable_report_names_each_defect_and_an_action() {
        let all = maknae_proto::ReplyDefect::ALL;
        let mut suffixes = std::collections::BTreeSet::new();
        for d in all {
            let text = reply_unusable_report(d);
            let prefix = format!("stopped: reply-unusable: {}: ", d.name());
            let suffix = text.strip_prefix(&prefix).expect(&text);
            assert!(!suffix.is_empty());
            let (why, action) = suffix.rsplit_once(": ").expect(&text);
            assert!(!why.is_empty(), "{text}");
            assert!(
                action.starts_with("retry") || action.starts_with("ask"),
                "{text}"
            );
            for banned in [
                "providers.yaml",
                "your Vault",
                "maknae login",
                "this entry's",
            ] {
                assert!(!suffix.contains(banned), "{text}");
            }
            assert!(text.len() <= maknae_config::PROMPT_MAX_BYTES_FLOOR);
            suffixes.insert(suffix.to_string());
        }
        assert_eq!(suffixes.len(), all.len());
    }

    fn stop_class_static(class: &str) -> &'static str {
        [
            "prompt-refused",
            "prompt-malformed",
            "egress-unavailable",
            "frame-bound",
            "reply-unusable",
            "step-budget",
            "too-many-tool-calls",
        ]
        .into_iter()
        .find(|c| *c == class)
        .unwrap()
    }

    #[tokio::test]
    async fn ending_4_a_budget_stop_is_reported_and_a_refused_stop_report_follows_the_refused_report_rule(
    ) {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = (1..=8).map(|i| read(&format!("c{i}"), "/w/a")).collect();
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report stopped: step-budget"]));
        assert_eq!(events, vec![ended(1, Ending::Stopped("step-budget"))]);

        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        let mut three = read("c1", "/w/a").unwrap();
        three.tool_calls = vec![three.tool_calls[0].clone(); 3];
        f.replies = VecDeque::from([Ok(three)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
        f.beats.push_back(Ok(BeatAnswer::Idle));
        let (log, events) = run(f).await;
        assert_eq!(
            reports(&log),
            strs(&["report stopped: too-many-tool-calls"])
        );
        let at = log.iter().position(|l| l.starts_with("report")).unwrap();
        assert_eq!(log[at + 1..at + 3], strs(&["beat 0", "uncite"])[..]);
        assert_eq!(events, vec![ended(1, Ending::Gone)]);
    }

    #[tokio::test]
    async fn ending_5_a_held_task_at_the_done_heartbeat_is_never_reported_and_only_its_conversation_is_closed(
    ) {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Held))));
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        let mut want = strs(&["beat 0", "uncite", &format!("close {CONV}")]);
        want.extend(tail());
        assert_eq!(&log[at + 1..], &want[..]);
        assert_eq!(events, vec![ended(1, Ending::Held)]);
    }

    #[tokio::test]
    async fn ending_6_a_closed_or_idle_task_at_the_done_heartbeat_is_never_reported() {
        for beat in [
            Ok(BeatAnswer::State(view(TaskState::Closed))),
            Ok(BeatAnswer::Idle),
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.beats.push_back(beat);
            f.replies = VecDeque::from([answer("a1")]);
            let (log, events) = run(f).await;
            assert!(reports(&log).is_empty());
            assert_eq!(events, vec![ended(1, Ending::Gone)]);
        }
    }

    #[tokio::test]
    async fn the_done_heartbeat_is_retried_until_it_is_answered() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats
            .extend([Ok(BeatAnswer::Refused(refused())), Err("reset".into())]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, _) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        assert_eq!(
            log[at + 1..at + 7],
            strs(&[
                "beat 0",
                "sleep 5",
                "beat 0",
                "sleep 1",
                "beat 0",
                "report a1"
            ])[..]
        );
    }

    #[tokio::test]
    async fn ending_7_a_task_left_over_from_before_a_restart_is_reported_and_never_rerun() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        for n in 1..=2 {
            f.tasks.insert(n, Ok(signed(n, &format!("prompt-{n}"))));
        }
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.replies = VecDeque::from([answer("a2")]);
        let (log, events) = run(f).await;
        let mut want = strs(&[
            "beat 0",
            "claim",
            "verify",
            "cite t1",
            "report stopped: agent restarted",
            "uncite",
            "claim",
        ]);
        want.extend(fresh_start(2));
        assert_eq!(&log[..want.len()], &want[..]);
        assert_eq!(log.iter().filter(|l| l.starts_with("prompt")).count(), 1);
        assert_eq!(
            events,
            vec![ended(1, Ending::Restarted), ended(2, Ending::Answered)]
        );
    }

    #[tokio::test]
    async fn a_leftover_released_after_a_hold_runs_fresh_not_reported_restarted() {
        for startup in [
            Ok(BeatAnswer::State(view(TaskState::Held))),
            follow_ups(0, &[]),
        ] {
            let mut f = Fake::default();
            f.beats.push_back(startup);
            f.tasks.insert(1, Ok(signed(1, "prompt-1")));
            f.claims = VecDeque::from([delivered_fresh(1, PART)]);
            f.replies = VecDeque::from([answer("a1")]);
            let (log, events) = run(f).await;
            assert_eq!(reports(&log), strs(&["report a1"]));
            assert_eq!(events, vec![ended(1, Ending::Answered)]);
        }
    }

    #[tokio::test]
    async fn a_fresh_redelivery_of_the_kept_id_closes_its_conversation_and_starts_again() {
        let mut f = fake();
        f.claims = VecDeque::from([
            delivered(1, PART),
            Err("lost".into()),
            delivered_fresh(1, PART),
        ]);
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.replies = VecDeque::from([
            Err(PlaneError::Transport("leaf expired".into())),
            answer("a1"),
        ]);
        let (log, events) = run(f).await;
        assert_eq!(log.iter().filter(|l| l.starts_with("open")).count(), 2);
        assert_eq!(reports(&log), strs(&["report a1"]));
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
        let at = log.iter().rposition(|l| l == "cite t1").unwrap();
        assert_eq!(
            log[at - 2..at],
            strs(&["verify", &format!("close {CONV}")])[..]
        );
    }

    #[tokio::test]
    async fn another_task_failing_verification_keeps_the_leftover_marked() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(
            2,
            Err(Unverified::Failed {
                task: id(2),
                class: VerifyClass::NotKernel,
            }),
        );
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.claims = VecDeque::from([delivered(2, PART), delivered(1, PART)]);
        let (log, events) = run(f).await;
        assert_eq!(
            reports(&log),
            strs(&[
                "report refused: this task's kernel signature did not verify (not-kernel)",
                &format!("report {RESTARTED}"),
            ])
        );
        assert_eq!(
            events,
            vec![
                ended(2, Ending::Unverified(VerifyClass::NotKernel)),
                ended(1, Ending::Restarted)
            ]
        );
        assert!(!log.iter().any(|l| l.starts_with("open")), "{log:?}");
    }

    #[tokio::test]
    async fn another_task_cut_on_delivery_keeps_the_leftover_marked() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.tasks.insert(2, Ok(signed(2, "prompt-2")));
        f.claims = VecDeque::from([delivered(2, PART), delivered(1, PART)]);
        f.claim_states = VecDeque::from([vec![state(2, vec![run_of(2, 1)])]]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&[&format!("report {RESTARTED}")]));
        assert_eq!(
            events,
            vec![
                ended(2, Ending::Cut(ResourceKind::Task)),
                ended(1, Ending::Restarted)
            ]
        );
    }

    #[tokio::test]
    async fn a_leftover_cut_on_delivery_is_no_longer_marked() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(1, Ok(signed(1, "prompt-1")));
        f.claims = VecDeque::from([delivered(1, PART), handed_run(1, 2, PART, false)]);
        f.claim_states = VecDeque::from([vec![state(2, vec![run_of(1, 1)])]]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        assert_eq!(reports(&log), strs(&["report a1"]));
        assert_eq!(
            events,
            vec![
                ended(1, Ending::Cut(ResourceKind::Task)),
                ended(1, Ending::Answered)
            ]
        );
    }

    #[tokio::test]
    async fn a_leftover_that_fails_verification_is_refused_not_reported_restarted() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(
            1,
            Err(Unverified::Failed {
                task: id(1),
                class: VerifyClass::NotKernel,
            }),
        );
        f.tasks.insert(2, Ok(signed(2, "prompt-2")));
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.replies = VecDeque::from([answer("a2")]);
        let (log, events) = run(f).await;
        assert_eq!(
            reports(&log),
            strs(&[
                "report refused: this task's kernel signature did not verify (not-kernel)",
                "report a2"
            ])
        );
        assert_eq!(
            events,
            vec![
                ended(1, Ending::Unverified(VerifyClass::NotKernel)),
                ended(2, Ending::Answered)
            ]
        );
    }

    #[tokio::test]
    async fn ending_8_shutdown_mid_task_sends_no_report() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.shutdown_at_prompt = Some(1);
        f.replies = VecDeque::from([read("c1", "/w/a")]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        assert_eq!(log[at + 1..], strs(&["uncite", "uncite"])[..]);
        assert!(reports(&log).is_empty());
        assert!(!log.iter().any(|l| l.starts_with("read")));
        assert_eq!(events, vec![ended(1, Ending::Shutdown)]);
    }

    #[tokio::test]
    async fn ending_9_a_lost_connection_reconnects_with_backoff_and_resumes_the_same_conversation()
    {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.beats.extend([
            Err("reset".into()),
            Err("reset".into()),
            follow_ups(0, &["fu-629"]),
        ]);
        f.replies = VecDeque::from([
            read("c1", "/w/a"),
            Err(PlaneError::Transport("kernel restarted".into())),
            answer("a1"),
        ]);
        let (log, events, w) = run_with(f, PersonaMode::Own).await;
        let at = log.iter().position(|l| l == "prompt 3").unwrap();
        assert_eq!(
            log[at + 1..at + 9],
            strs(&[
                "sleep 1", "beat 0", "sleep 2", "beat 0", "sleep 4", "beat 0", "prompt 4", "beat 1"
            ])[..]
        );
        assert_eq!(log.iter().filter(|l| l.starts_with("open")).count(), 1);
        assert_eq!(user_text(&w.lock().unwrap().sent[2][3]), "fu-629");
        assert_eq!(reports(&log), strs(&["report a1"]));
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn ending_9_a_reconnect_that_finds_the_task_held_or_gone_ends_it_without_a_report() {
        for (beat, ending) in [
            (Ok(BeatAnswer::State(view(TaskState::Held))), Ending::Held),
            (Ok(BeatAnswer::State(view(TaskState::Closed))), Ending::Gone),
            (Ok(BeatAnswer::Idle), Ending::Gone),
        ] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.beats.push_back(beat);
            f.replies = VecDeque::from([Err(PlaneError::Transport("leaf expired".into()))]);
            let (log, events) = run(f).await;
            let at = log.iter().position(|l| l == "prompt 1").unwrap();
            let mut want = strs(&["sleep 1", "beat 0", "uncite", &format!("close {CONV}")]);
            want.extend(tail());
            assert_eq!(&log[at + 1..], &want[..]);
            assert_eq!(events, vec![ended(1, ending)]);
        }
    }

    #[tokio::test]
    async fn ending_9_a_redelivery_of_the_held_id_resumes_it_and_does_not_start_a_new_one() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(1, PART)]);
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.replies = VecDeque::from([
            Err(PlaneError::Transport("leaf expired".into())),
            answer("a1"),
        ]);
        let (log, events) = run(f).await;
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        assert_eq!(
            log[at + 1..at + 10],
            strs(&[
                "sleep 1",
                "beat 0",
                "uncite",
                "claim",
                "verify",
                "cite t1",
                "prompt 1",
                "beat 0",
                "report a1"
            ])[..]
        );
        assert_eq!(log.iter().filter(|l| l.starts_with("open")).count(), 1);
        assert_eq!(log.iter().filter(|l| l.starts_with("mkdir")).count(), 2);
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn a_covered_redelivery_of_the_held_id_closes_its_conversation_and_starts_nothing() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(1, PART)]);
        f.claim_states = VecDeque::from([vec![], vec![state(2, vec![run_of(1, 1)])]]);
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.replies = VecDeque::from([Err(PlaneError::Transport("leaf expired".into()))]);
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        let at = log.iter().rposition(|l| l == "verify").unwrap();
        assert_eq!(log[at + 1], format!("close {CONV}"), "{log:?}");
        assert_eq!(log.iter().filter(|l| l.starts_with("cite")).count(), 1);
        assert_eq!(log.iter().filter(|l| l.starts_with("prompt")).count(), 1);
    }

    #[tokio::test]
    async fn a_redelivery_of_another_id_drops_the_held_task_and_starts_fresh() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.replies = VecDeque::from([Err(PlaneError::Transport("x".into())), answer("a2")]);
        let (log, events) = run(f).await;
        assert_eq!(log.iter().filter(|l| l.starts_with("open")).count(), 2);
        assert_eq!(reports(&log), strs(&["report a2"]));
        assert_eq!(events, vec![ended(2, Ending::Answered)]);
        let at = log.iter().position(|l| l == "cite t2").unwrap();
        assert_eq!(
            log[at - 2..at],
            strs(&["verify", &format!("close {CONV}")])[..]
        );
    }

    #[tokio::test]
    async fn a_held_task_that_fails_verification_on_redelivery_is_refused_and_dropped() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(8, PART)]);
        f.tasks.insert(
            8,
            Err(Unverified::Failed {
                task: id(1),
                class: VerifyClass::Key,
            }),
        );
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.replies = VecDeque::from([Err(PlaneError::Transport("x".into()))]);
        let (mut d, w) = driver(f, PersonaMode::Own);
        d.run().await;
        assert!(d.held.is_none());
        let log = w.lock().unwrap().log.clone();
        assert_eq!(
            reports(&log),
            strs(&["report refused: this task's kernel signature did not verify (key)"])
        );
        let at = log.iter().rposition(|l| l == "verify").unwrap();
        assert_eq!(
            log[at + 1..at + 3],
            strs(&[&format!("close {CONV}"), "cite t1"])[..]
        );
    }

    #[tokio::test]
    async fn ending_1_a_resume_that_finds_the_answer_already_held_reports_it() {
        let f = Fake {
            replies: VecDeque::from([answer("held-629")]),
            ..Fake::default()
        };
        let (mut d, w) = driver(f, PersonaMode::Own);
        let mut session = Session::new(CONV, "q", d.config.budget, d.config.context, None);
        let first = session.run(&mut d.plane, &mut |_| {}).await;
        assert_eq!(first.answer.as_ref().map(|a| a.expose()), Some("held-629"));
        let held = Held {
            id: id(1),
            run: TaskRun {
                task: id(1),
                run: 1,
            },
            session,
            cwd: format!("{HOME}/{PART}"),
            bindings: Bound::of(vec![]),
            seen: 0,
            last_beat: Duration::ZERO,
            answer: first.answer.map(|a| a.into_inner()),
            resumes: 0,
        };
        d.work(held, Then::Resume(News::default())).await;
        let log = w.lock().unwrap().log.clone();
        assert_eq!(
            log,
            strs(&["prompt 1", "beat 0", "report held-629", "uncite"])
        );
        assert_eq!(w.lock().unwrap().events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn a_session_the_kernel_will_not_open_is_reported_stopped() {
        for e in [PlaneError::Refused, PlaneError::Transport("reset".into())] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.open_error = Some(e);
            let (log, events) = run(f).await;
            let at = log.iter().position(|l| l.starts_with("open")).unwrap();
            let mut want = strs(&["report stopped: session-unavailable", "uncite"]);
            want.extend(tail());
            assert_eq!(&log[at + 1..], &want[..]);
            assert_eq!(events, vec![ended(1, Ending::Stopped(SESSION_UNAVAILABLE))]);
        }
    }

    #[tokio::test]
    async fn a_fixed_report_refused_then_held_is_not_sent_again() {
        let mut f = fake();
        f.tasks.insert(
            9,
            Err(Unverified::Failed {
                task: id(9),
                class: VerifyClass::Agent,
            }),
        );
        f.claims = VecDeque::from([delivered(9, PART)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Held))));
        let (log, events) = run(f).await;
        assert_eq!(reports(&log).len(), 1);
        assert_eq!(events, vec![ended(9, Ending::Held)]);
    }

    #[tokio::test]
    async fn a_fixed_report_that_does_not_fit_is_never_retried() {
        let mut f = Fake::default();
        f.beats.push_back(follow_ups(0, &[]));
        f.tasks.insert(1, Ok(signed(1, "p")));
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.reports = VecDeque::from([Ok(ReportOutcome::TooLarge)]);
        let (log, events) = run(f).await;
        assert_eq!(
            log,
            strs(&[
                "beat 0",
                "claim",
                "verify",
                "cite t1",
                "report stopped: agent restarted",
                "uncite",
                "sleep 990",
                "claim",
                "sleep 5",
                "uncite"
            ])
        );
        assert_eq!(events, vec![ended(1, Ending::Unsendable)]);
    }

    #[tokio::test]
    async fn shutdown_while_reporting_or_reconnecting_ends_with_no_further_request() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.shutdown_on_report = true;
        f.reports = VecDeque::from([Ok(ReportOutcome::Refused(refused()))]);
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events) = run(f).await;
        assert_eq!(
            &log[log.len() - 3..],
            &strs(&["report a1", "uncite", "uncite"])[..]
        );
        assert_eq!(events, vec![ended(1, Ending::Shutdown)]);

        for reply in [answer("a1"), Err(PlaneError::Transport("reset".into()))] {
            let mut f = fake();
            f.claims = VecDeque::from([delivered(1, PART)]);
            f.shutdown_at_prompt = Some(1);
            f.replies = VecDeque::from([reply]);
            let (log, events) = run(f).await;
            assert!(!log
                .iter()
                .skip(1)
                .any(|l| l.starts_with("beat") || l.starts_with("report")));
            assert_eq!(events, vec![ended(1, Ending::Shutdown)]);
        }
    }

    async fn stopped(f: Fake) -> (Vec<String>, Vec<DriverEvent>, Vec<String>) {
        let (mut d, w) = driver(f, PersonaMode::Own);
        settle(&mut d).await;
        let g = w.lock().unwrap();
        let at = g.stopped_at.expect("the stop was never read");
        (g.log.clone(), g.events.clone(), g.log[at..].to_vec())
    }

    /// A task's own stop closes its conversation at once.
    fn stopped_then_idle() -> Vec<String> {
        let mut v = strs(&["uncite", &format!("close {CONV}")]);
        v.extend(tail());
        v
    }

    fn stopping(at: StopAt, stop: Stop) -> Fake {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.stop_at = Some((at, stop));
        f.hang = true;
        f
    }

    fn acks(w: &Shared) -> Vec<(String, Applied)> {
        let g = w.lock().unwrap();
        g.acks.iter().map(|(l, a)| (l.clone(), a.applied)).collect()
    }

    fn applied_at(w: &Shared, line: &str) -> Vec<Applied> {
        acks(w)
            .into_iter()
            .filter(|(l, _)| l == line)
            .map(|(_, a)| a)
            .collect()
    }

    #[tokio::test]
    async fn a_stop_cuts_the_model_turn_in_flight() {
        let f = stopping(StopAt::Prompt(1), Stop::Task);
        let (log, events, after) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert_eq!(after, stopped_then_idle(), "{log:?}");
        assert!(reports(&log).is_empty());
    }

    #[tokio::test]
    async fn a_stop_cuts_each_kernel_tool_call_in_flight() {
        let file = |name: &str| call(name, "c1", r#"{"path":"/w/a"}"#);
        let cases = [
            (read("c1", "/w/a"), "read", false, "read /w/a"),
            (
                call("write_file", "c1", r#"{"path":"/w/a","content":"x"}"#),
                "write",
                false,
                "write /w/a",
            ),
            (file("list_directory"), "list", false, "list /w/a"),
            (file("stat_path"), "stat", false, "stat /w/a"),
            (file("make_directory"), "mkdir", false, "mkdir /w/a"),
            (file("delete_path"), "delete", false, "delete /w/a false"),
            (task_agent_call(), "submit", false, "submit jin"),
            (task_agent_call(), "sub status", true, "sub status"),
        ];
        for (reply, op, accept_subs, line) in cases {
            let mut f = stopping(StopAt::Call(op), Stop::Task);
            f.accept_subs = accept_subs;
            f.replies = VecDeque::from([reply]);
            let (log, events, after) = stopped(f).await;
            assert_eq!(log[log.len() - after.len() - 1], line, "{op}");
            assert_eq!(
                events,
                vec![ended(1, Ending::Cut(ResourceKind::Task))],
                "{op}"
            );
            assert_eq!(after, stopped_then_idle(), "{op}: {log:?}");
            assert!(reports(&log).is_empty(), "{op}");
        }
    }

    #[tokio::test]
    async fn a_stop_cuts_the_hooks_heartbeat_in_flight() {
        let mut f = stopping(StopAt::Beat, Stop::Task);
        f.step_cost = HEARTBEAT_EVERY;
        f.replies = VecDeque::from([read("c1", "/w/a")]);
        let (log, events, after) = stopped(f).await;
        assert_eq!(log[log.len() - after.len() - 1], "beat 0");
        assert_eq!(log[log.len() - after.len() - 2], "read /w/a");
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert_eq!(after, stopped_then_idle(), "{log:?}");
        assert!(reports(&log).is_empty());
    }

    #[tokio::test]
    async fn a_covered_task_is_cut_through_the_drivers_cancel_path_and_its_files_and_records_are_kept(
    ) {
        for (stop, kind, closed) in [
            (Stop::Task, ResourceKind::Task, true),
            (Stop::Agent, ResourceKind::Agent, false),
            (Stop::Everything, ResourceKind::Site, false),
        ] {
            let mut f = stopping(StopAt::Call("write"), stop);
            f.replies =
                VecDeque::from([call("write_file", "c1", r#"{"path":"/w/a","content":"x"}"#)]);
            f.w.lock().unwrap().shutdown_at_sleep = Some(3);
            let (log, events, after) = stopped(f).await;
            assert_eq!(events, vec![ended(1, Ending::Cut(kind))], "{stop:?}");
            assert_eq!(after[0], "uncite", "{stop:?}: {log:?}");
            assert_eq!(
                after.contains(&format!("close {CONV}")),
                closed,
                "{stop:?}: {log:?}"
            );
            for gone in ["delete", "report", "write"] {
                assert!(
                    !after.iter().any(|l| l.starts_with(gone)),
                    "{stop:?}: {gone} after the cut: {log:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_stop_read_during_a_tasks_start_ends_it_before_its_next_request() {
        for at in [
            "mkdir partition",
            "mkdir tmp",
            "persona partition",
            "persona home",
            "persona etc",
        ] {
            let mut f = stopping(StopAt::Call(at), Stop::Task);
            f.hang = false;
            let (log, events, after) = stopped(f).await;
            assert_eq!(
                events,
                vec![ended(1, Ending::Cut(ResourceKind::Task))],
                "{at}"
            );
            let mut want = strs(&["uncite"]);
            want.extend(tail());
            assert_eq!(after, want, "{at}: {log:?}");
        }
        let mut f = stopping(StopAt::Call("open"), Stop::Task);
        f.hang = false;
        let (log, events, after) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert_eq!(
            after,
            stopped_then_idle(),
            "the opened conversation is closed: {log:?}"
        );
    }

    #[tokio::test]
    async fn a_conversation_cut_under_the_agents_stop_is_closed_once_claiming_resumes_before_the_claim(
    ) {
        let mut f = stopping(StopAt::Prompt(1), Stop::Agent);
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.replies = VecDeque::from([answer("a2")]);
        f.w.lock().unwrap().read_at = Some((3, state(5, vec![])));
        let (log, events, after) = stopped(f).await;
        assert_eq!(
            events,
            vec![
                ended(1, Ending::Cut(ResourceKind::Agent)),
                ended(2, Ending::Answered)
            ]
        );
        assert_eq!(
            after[..6],
            strs(&[
                "uncite",
                "sleep 5",
                "sleep 5",
                "sleep 5",
                &format!("close {CONV}"),
                "claim"
            ]),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_close_of_a_task_cut_that_fails_is_tried_again_after_a_back_off_before_the_next_claim(
    ) {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.close_error = Some(PlaneError::Unavailable);
        let (log, events, after) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        let close = format!("close {CONV}");
        let mut want = strs(&["uncite", &close, "sleep 1", &close]);
        want.extend(tail());
        assert_eq!(after, want, "{log:?}");
    }

    #[tokio::test]
    async fn a_task_cut_while_claiming_is_stopped_is_closed_once_claiming_resumes() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.stop_with_agent = true;
        f.w.lock().unwrap().read_at = Some((2, state(5, vec![])));
        let (log, events, after) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert_eq!(
            after[..5],
            strs(&[
                "uncite",
                "sleep 5",
                "sleep 5",
                &format!("close {CONV}"),
                "claim"
            ]),
            "{log:?}"
        );
    }

    fn closes(log: &[String]) -> Vec<usize> {
        let close = format!("close {CONV}");
        log.iter()
            .enumerate()
            .filter(|(_, l)| **l == close)
            .map(|(at, _)| at)
            .collect()
    }

    #[tokio::test]
    async fn a_close_that_fails_for_transport_or_capacity_is_kept_and_retried_after_each_back_off()
    {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.close_errors = VecDeque::from([
            PlaneError::Transport("lost".into()),
            PlaneError::Unavailable,
            PlaneError::Transport("lost".into()),
        ]);
        f.refuse_claims = true;
        f.w.lock().unwrap().shutdown_at_sleep = Some(12);
        let (log, events, _) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        let at = closes(&log);
        assert_eq!(at.len(), 4, "{log:?}");
        for retry in &at[1..] {
            assert_eq!(log[retry - 1], "sleep 1", "{log:?}");
        }
    }

    #[tokio::test]
    async fn an_answered_tasks_close_that_fails_for_transport_is_kept_and_retried() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.close_errors = VecDeque::from([PlaneError::Transport("lost".into())]);
        f.refuse_claims = true;
        f.w.lock().unwrap().shutdown_at_sleep = Some(6);
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
        let at = closes(&log);
        assert_eq!(at.len(), 2, "{log:?}");
        assert_eq!(log[at[1] - 1], "sleep 1", "{log:?}");
    }

    #[tokio::test]
    async fn a_close_is_given_a_bounded_number_of_refusals() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.close_errors = VecDeque::from(vec![PlaneError::Refused; 8]);
        f.refuse_claims = true;
        f.w.lock().unwrap().shutdown_at_sleep = Some(12);
        let (log, _) = run(f).await;
        assert_eq!(
            closes(&log).len(),
            usize::from(CLOSE_REFUSALS_MAX),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_close_the_kernel_declines_is_noted_and_dropped() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.close_errors = VecDeque::from([PlaneError::Declined {
            code: maknae_proto::ProtoErrCode::Internal,
            reason: "no".into(),
        }]);
        f.refuse_claims = true;
        f.w.lock().unwrap().shutdown_at_sleep = Some(6);
        let (log, _) = run(f).await;
        assert_eq!(closes(&log).len(), 1, "{log:?}");
    }

    #[tokio::test]
    async fn a_close_refused_as_the_agents_stop_lands_is_kept_until_claiming_resumes() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.close_errors = VecDeque::from([PlaneError::Refused]);
        f.stop_at_close = Some(1);
        f.w.lock().unwrap().read_at = Some((2, state(9, vec![])));
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
        let at = closes(&log);
        assert_eq!(at.len(), 2, "{log:?}");
        assert_eq!(log[at[1] + 1], "claim", "{log:?}");
        assert!(!log[at[0]..at[1]].contains(&"claim".to_string()), "{log:?}");
    }

    #[tokio::test]
    async fn a_stop_read_during_the_put_off_closes_holds_the_next_claim() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.close_error = Some(PlaneError::Transport("lost".into()));
        f.stop_at_close = Some(2);
        f.w.lock().unwrap().shutdown_at_sleep = Some(5);
        let (log, _, _) = stopped(f).await;
        let at = closes(&log);
        assert_eq!(at.len(), 2, "{log:?}");
        assert!(!log[at[1]..].contains(&"claim".to_string()), "{log:?}");
    }

    #[tokio::test]
    async fn a_shutdown_during_the_put_off_closes_makes_no_claim() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.close_error = Some(PlaneError::Transport("lost".into()));
        f.shutdown_at_close = Some(2);
        let (log, _, _) = stopped(f).await;
        let at = closes(&log);
        assert_eq!(at.len(), 2, "{log:?}");
        assert!(!log[at[1]..].contains(&"claim".to_string()), "{log:?}");
    }

    #[tokio::test]
    async fn a_covered_delivery_holds_its_claim_until_the_held_conversation_is_closed() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART), delivered(1, PART)]);
        f.claim_states = VecDeque::from([vec![], vec![state(2, vec![run_of(1, 1)])]]);
        f.beats.push_back(Ok(BeatAnswer::Refused(refused())));
        f.replies = VecDeque::from([Err(PlaneError::Transport("leaf expired".into()))]);
        let w = Arc::clone(&f.w);
        let (log, _) = run(f).await;
        assert_eq!(closes(&log).len(), 1, "{log:?}");
        assert_eq!(applied_at(&w, "close"), [Applied::Through(1)]);
    }

    #[tokio::test]
    async fn a_close_put_off_and_refused_is_noted_and_dropped() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Everything);
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.close_error = Some(PlaneError::Declined {
            code: maknae_proto::ProtoErrCode::Internal,
            reason: "no".into(),
        });
        f.refuse_claims = true;
        {
            let mut w = f.w.lock().unwrap();
            w.read_at = Some((2, state(5, vec![])));
            w.shutdown_at_sleep = Some(6);
        }
        let (log, events, _) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Site))]);
        let at = log.iter().position(|l| l.starts_with("close")).unwrap();
        assert_eq!(log[at + 1], "claim", "{log:?}");
        let closes = log.iter().filter(|l| l.starts_with("close")).count();
        assert_eq!(closes, 1, "{log:?}");
    }

    #[tokio::test]
    async fn the_closes_put_off_are_bounded_by_the_kernels_cap_and_the_oldest_goes() {
        let (mut d, w) = driver(fake(), PersonaMode::Own);
        for n in 0..=UNCLOSED_MAX {
            d.put_off_close(ConversationId::parse(&format!("{n:032x}")).unwrap(), 0);
        }
        d.close_unclosed().await;
        let closes: Vec<_> = w
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| l.starts_with("close"))
            .cloned()
            .collect();
        let want: Vec<_> = (1..=UNCLOSED_MAX)
            .map(|n| format!("close {n:032x}"))
            .collect();
        assert_eq!(closes, want);
        assert!(d.unclosed.is_empty());
    }

    #[tokio::test]
    async fn the_closes_put_off_end_at_a_stop_or_a_shutdown_read_during_one() {
        for stop in [true, false] {
            let mut f = fake();
            match stop {
                true => f.stop_at_close = Some(1),
                false => f.shutdown_at_close = Some(1),
            }
            let (mut d, w) = driver(f, PersonaMode::Own);
            for n in 0..2 {
                d.put_off_close(ConversationId::parse(&format!("{n:032x}")).unwrap(), 0);
            }
            d.close_unclosed().await;
            let closes = w.lock().unwrap().log.clone();
            assert_eq!(closes, [format!("close {:032x}", 0)], "stop {stop}");
            assert_eq!(d.unclosed.len(), 1, "stop {stop}");
        }
    }

    #[tokio::test]
    async fn stop_everything_cuts_the_worked_task_and_claims_nothing_until_a_state_lifts_it() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Everything);
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.replies = VecDeque::from([answer("a2")]);
        f.w.lock().unwrap().read_at = Some((3, state(5, vec![])));
        let (log, events, after) = stopped(f).await;
        assert_eq!(
            events,
            vec![
                ended(1, Ending::Cut(ResourceKind::Site)),
                ended(2, Ending::Answered)
            ]
        );
        assert_eq!(
            after[..6],
            strs(&[
                "uncite",
                "sleep 5",
                "sleep 5",
                "sleep 5",
                &format!("close {CONV}"),
                "claim"
            ]),
            "{log:?}"
        );
        assert_eq!(reports(&log), strs(&["report a2"]));
    }

    #[tokio::test]
    async fn a_stop_cuts_a_resumed_run_and_notes_the_loop_events_before_it() {
        let mut f = stopping(StopAt::Prompt(3), Stop::Task);
        f.replies = VecDeque::from([
            call("list_directory", "l1", r#"{"path":"/w/a"}"#),
            answer("a1"),
        ]);
        f.beats.push_back(follow_ups(0, &["more"]));
        let (log, events, after) = stopped(f).await;
        assert_eq!(
            events,
            vec![
                DriverEvent::Loop(LoopEvent::Diagnostic("listed /w/a".into())),
                ended(1, Ending::Cut(ResourceKind::Task))
            ]
        );
        assert_eq!(after, stopped_then_idle(), "{log:?}");
        assert!(reports(&log).is_empty());
    }

    #[tokio::test]
    async fn a_stop_that_lands_between_steps_ends_the_task_before_its_report() {
        let mut f = stopping(StopAt::Beat, Stop::Task);
        f.hang = false;
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events, after) = stopped(f).await;
        assert_eq!(after, stopped_then_idle(), "{log:?}");
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert!(reports(&log).is_empty());
    }

    #[tokio::test]
    async fn the_next_task_after_a_stop_is_claimed_and_worked() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.claims = VecDeque::from([delivered(1, PART), delivered(2, PART)]);
        f.replies = VecDeque::from([answer("a2")]);
        let (log, events, after) = stopped(f).await;
        assert_eq!(
            events,
            vec![
                ended(1, Ending::Cut(ResourceKind::Task)),
                ended(2, Ending::Answered)
            ]
        );
        assert_eq!(
            after[..3],
            strs(&["uncite", &format!("close {CONV}"), "claim"])
        );
        let cites: Vec<_> = after.iter().filter(|l| l.starts_with("cite")).collect();
        assert_eq!(cites, vec!["cite t2"], "{log:?}");
        assert_eq!(reports(&log), strs(&["report a2"]));
        let at = after.iter().position(|l| l == "cite t2").unwrap();
        assert!(after[at..].iter().any(|l| l == "prompt 1"));
    }

    #[tokio::test]
    async fn a_stop_for_another_task_leaves_the_worked_one_running() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.stop_for = Some(id(2));
        f.replies = VecDeque::from([answer("a1")]);
        let (log, events, after) = stopped(f).await;
        assert_eq!(after[0], "beat 0", "{log:?}");
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn a_stop_for_a_run_not_worked_is_applied_at_once_while_another_task_runs() {
        let mut f = stopping(StopAt::Prompt(1), Stop::Task);
        f.stop_for = Some(id(2));
        f.replies = VecDeque::from([answer("a1")]);
        let w = Arc::clone(&f.w);
        let (log, events, _) = stopped(f).await;
        assert_eq!(applied_at(&w, "stopped"), [Applied::Through(2)], "{log:?}");
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn applied_is_reported_only_after_the_step_is_cut() {
        let f = stopping(StopAt::Prompt(1), Stop::Task);
        let w = Arc::clone(&f.w);
        let (log, _, _) = stopped(f).await;
        assert_eq!(applied_at(&w, "stopped"), [Applied::Through(1)], "{log:?}");
        assert_eq!(applied_at(&w, "uncite")[0], Applied::Through(1));
        assert_eq!(
            applied_at(&w, "claim"),
            [Applied::Through(1), Applied::Through(2)]
        );
    }

    #[tokio::test]
    async fn a_claim_in_flight_when_its_runs_stop_arrives_is_not_started_and_only_then_is_the_stop_applied(
    ) {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.claim_states = VecDeque::from([vec![state(2, vec![run_of(1, 1)])]]);
        let w = Arc::clone(&f.w);
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert_eq!(
            log,
            strs(&["beat 0", "claim", "verify", "claim", "sleep 5", "uncite"])
        );
        assert_eq!(applied_at(&w, "claim read"), [Applied::Through(1)]);
        assert_eq!(
            applied_at(&w, "claim"),
            [Applied::Through(1), Applied::Through(2)]
        );
    }

    #[tokio::test]
    async fn a_claim_reply_for_a_run_whose_cut_has_already_retired_is_not_started() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        let (mut d, w) = driver(f, PersonaMode::Own);
        let sender = d.stops_handle();
        sender.replace(state(2, vec![run_of(1, 1)]));
        sender.replace(state(3, vec![]));
        assert_eq!(sender.ack().applied, Applied::Through(3));
        settle(&mut d).await;
        let g = w.lock().unwrap();
        assert_eq!(g.events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert!(!g.log.iter().any(|l| l.starts_with("cite")), "{:?}", g.log);
    }

    #[tokio::test]
    async fn a_task_claimed_again_after_a_release_is_not_covered_by_the_cut_of_its_earlier_run() {
        let mut f = fake();
        f.claims = VecDeque::from([Ok(ClaimAnswer::Delivered(TaskDelivery {
            signed: Bytes::new(Zeroizing::new(vec![1])),
            partition: PART.into(),
            fresh: true,
            run: 2,
        }))]);
        f.replies = VecDeque::from([answer("a1")]);
        let (mut d, w) = driver(f, PersonaMode::Own);
        let sender = d.stops_handle();
        sender.replace(state(2, vec![run_of(1, 1)]));
        sender.replace(state(3, vec![]));
        settle(&mut d).await;
        let g = w.lock().unwrap();
        assert_eq!(g.events, vec![ended(1, Ending::Answered)]);
        assert_eq!(reports(&g.log), strs(&["report a1"]));
    }

    #[tokio::test]
    async fn nothing_is_claimed_while_the_agent_is_covered() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.w.lock().unwrap().shutdown_at_sleep = Some(4);
        let (mut d, w) = driver(f, PersonaMode::Own);
        d.stops_handle()
            .replace(state(2, vec![AgentResource::Agent]));
        settle(&mut d).await;
        let g = w.lock().unwrap();
        assert_eq!(
            g.log,
            strs(&["sleep 5", "sleep 5", "sleep 5", "sleep 5", "uncite"])
        );
        assert!(g.events.is_empty());
    }

    /// On its own thread, so a driver that spins without yielding fails the test instead of
    /// hanging it.
    #[test]
    fn a_driver_held_from_claiming_waits_between_looks() {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let f = fake();
            f.w.lock().unwrap().shutdown_at_sleep = Some(2);
            let (mut d, w) = driver(f, PersonaMode::Own);
            d.stops_handle()
                .replace(state(2, vec![AgentResource::Agent]));
            runtime.block_on(d.run());
            let _ = done.send(w.lock().unwrap().log.clone());
        });
        let log = finished
            .recv_timeout(Duration::from_secs(5))
            .expect("the driver spun without waiting");
        assert_eq!(log, strs(&["sleep 5", "sleep 5", "uncite"]));
    }

    #[tokio::test]
    async fn a_task_claimed_as_its_stop_lands_is_not_started() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.claim_states = VecDeque::from([vec![state(2, vec![AgentResource::Agent])]]);
        f.w.lock().unwrap().shutdown_at_sleep = Some(2);
        let w = Arc::clone(&f.w);
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Agent))]);
        assert_eq!(
            log,
            strs(&["beat 0", "claim", "verify", "sleep 5", "sleep 5", "uncite"])
        );
        assert_eq!(applied_at(&w, "claim read"), [Applied::Through(1)]);
        assert_eq!(applied_at(&w, "uncite"), [Applied::Through(2)]);
    }

    #[tokio::test]
    async fn a_release_resumes_claiming() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.w.lock().unwrap().read_at = Some((2, state(3, vec![])));
        let (mut d, w) = driver(f, PersonaMode::Own);
        d.stops_handle()
            .replace(state(2, vec![AgentResource::Site]));
        settle(&mut d).await;
        let g = w.lock().unwrap();
        assert_eq!(g.log[..4], strs(&["sleep 5", "sleep 5", "beat 0", "claim"]));
        assert_eq!(g.events, vec![ended(1, Ending::Answered)]);
    }

    #[tokio::test]
    async fn the_first_poll_completes_before_the_first_claim() {
        let mut f = fake();
        f.unread = true;
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.w.lock().unwrap().read_at = Some((3, state(1, vec![])));
        let w = Arc::clone(&f.w);
        let (log, events) = run(f).await;
        assert_eq!(
            log[..5],
            strs(&["sleep 5", "sleep 5", "sleep 5", "beat 0", "claim"])
        );
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
        assert_eq!(applied_at(&w, "beat 0")[0], Applied::Through(1));
    }

    #[tokio::test]
    async fn a_task_the_kernel_calls_gone_under_its_stop_ends_cut_and_its_conversation_is_closed() {
        let mut f = stopping(StopAt::Beat, Stop::Task);
        f.hang = false;
        f.step_cost = HEARTBEAT_EVERY;
        f.replies = VecDeque::from([read("c1", "/w/a")]);
        f.beats
            .push_back(Ok(BeatAnswer::State(view(TaskState::Closed))));
        let (log, events, after) = stopped(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        assert_eq!(after, stopped_then_idle(), "{log:?}");
    }

    #[tokio::test]
    async fn a_stop_read_while_the_driver_is_quiet_is_applied_at_once() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([answer("a1")]);
        f.reports = VecDeque::from([Ok(ReportOutcome::TooLarge), Ok(ReportOutcome::TooLarge)]);
        f.w.lock().unwrap().read_at = Some((1, state(2, vec![run_of(1, 1)])));
        let w = Arc::clone(&f.w);
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Unsendable)]);
        assert!(log.contains(&"sleep 990".to_string()), "{log:?}");
        assert_eq!(applied_at(&w, "read"), [Applied::Through(2)]);
    }

    #[tokio::test]
    async fn a_stop_read_while_reconnecting_ends_the_task_before_its_next_request() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.replies = VecDeque::from([Err(PlaneError::Transport("gone".into()))]);
        f.w.lock().unwrap().read_at = Some((1, state(2, vec![run_of(1, 1)])));
        let (log, events) = run(f).await;
        assert_eq!(events, vec![ended(1, Ending::Cut(ResourceKind::Task))]);
        let at = log.iter().position(|l| l == "prompt 1").unwrap();
        assert_eq!(
            log[at + 1..],
            strs(&[
                "sleep 1",
                "uncite",
                &format!("close {CONV}"),
                "claim",
                "sleep 5",
                "uncite"
            ])
        );
    }

    const TOOL_771: &str = "sentinel-771-tool";
    const CARGO_BUILD: &str = r#"{"program":"cargo","argv":["build"]}"#;

    #[tokio::test]
    async fn a_configured_call_inside_work_reaches_the_plane_with_the_held_cwd() {
        let mut f = fake();
        f.claims = VecDeque::from([delivered(1, PART)]);
        f.configured_tools = vec![TOOL_771];
        f.replies = VecDeque::from([
            call(TOOL_771, "c1", CARGO_BUILD),
            call("sentinel-771-nope", "c2", CARGO_BUILD),
            answer("a1"),
        ]);
        let (log, events, w) = run_with(f, PersonaMode::Own).await;
        assert!(
            log.contains(&format!("configured {TOOL_771} {}", part())),
            "{log:?}"
        );
        assert_eq!(events, vec![ended(1, Ending::Answered)]);
        let sent = w.lock().unwrap().sent.clone();
        assert_eq!(
            tool_text(sent[1].last().unwrap()),
            "exit status 0; the output is withheld\n\nsteps remaining: 7"
        );
        assert_eq!(
            tool_text(sent[2].last().unwrap()),
            "tool error: unknown tool sentinel-771-nope\n\nsteps remaining: 6"
        );
        let launched = log.iter().filter(|l| l.starts_with("configured")).count();
        assert_eq!(launched, 1, "{log:?}");
    }
}
