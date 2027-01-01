//! `maknae`, `maknae agent list` and `maknae agent <name>` (#630, #887): the
//! agent list, the session over every agent on a terminal
//! (`session_screen`), and the plain-line session with one agent, wired to
//! the kernel's tasker verbs. What a session decides is `maknae_client`'s.
use crate::screen::plain::{Line, Lines};
use crate::screen::rows::shown;
use crate::screen::run::Ending;
use crate::screen::term::{both_terminals, Session, TermError};
use crate::screen::tui::theme::Env;
use crate::session_screen::{skin, Skin};
use crate::stderr::errln;
use crate::tasking::session;
use crate::tasking::text::{self, Words};
use maknae_agent::hints::{choose, token_servers, ChooseBound, Forge, Links, RemoteUrl, Remotes};
use maknae_client::{
    alloc_of, Alloc, Answer, Body, Conversation, Desk, Entered, EntryId, Failure, Flow, Op,
    Standing, Untrusted,
};
use maknae_config::{AgentId, Document, TransportConfig};
use maknae_loop::tasker::{AgentRoster, TaskerClient, TaskerError};
use maknae_loop::workdir::Unreadable;
use maknae_proto::{
    Binding, BindingRequest, BoardUnseen, ForgeTokens, SecretText, StoppedAllView, TaskCursor,
    TaskPage, TaskRef, TaskReportPage, TaskView,
};
use maknae_vault::{ControlTrust, SanRule};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

const PLAIN_TICK: Duration = Duration::from_millis(250);
const CUT_OFF: &str =
    "a request was still being sent when the session ended; its outcome is unknown";

/// The tasker verbs the session sends, so tests can stand in for the kernel.
pub(crate) trait Tasker {
    async fn agents(&self) -> Result<AgentRoster, TaskerError>;
    async fn forges(&self) -> Result<Vec<Forge>, TaskerError>;
    async fn submit(
        &self,
        agent: &AgentId,
        text: SecretText,
        bindings: Vec<BindingRequest>,
        tokens: ForgeTokens,
    ) -> Result<TaskView, TaskerError>;
    async fn add(
        &self,
        task: &TaskRef,
        text: SecretText,
        bindings: Vec<BindingRequest>,
        tokens: ForgeTokens,
    ) -> Result<TaskView, TaskerError>;
    async fn status(&self, task: &TaskRef) -> Result<TaskView, TaskerError>;
    async fn stop(&self, task: &TaskRef) -> Result<TaskView, TaskerError>;
    async fn drop(&self, task: &TaskRef) -> Result<TaskView, TaskerError>;
    async fn stop_all(&self) -> Result<StoppedAllView, TaskerError>;
    async fn list_page(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
    ) -> Result<TaskPage, TaskerError>;
    async fn list(&self, agent: &AgentId) -> Result<Vec<TaskView>, TaskerError>;
    async fn collect(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
        task: Option<TaskRef>,
    ) -> Result<TaskReportPage, TaskerError>;
    fn board_unseen(&self) -> Option<BoardUnseen> {
        None
    }
}

impl Tasker for TaskerClient {
    async fn agents(&self) -> Result<AgentRoster, TaskerError> {
        self.all_agents().await
    }
    async fn forges(&self) -> Result<Vec<Forge>, TaskerError> {
        TaskerClient::forges(self).await
    }
    async fn submit(
        &self,
        agent: &AgentId,
        text: SecretText,
        bindings: Vec<BindingRequest>,
        tokens: ForgeTokens,
    ) -> Result<TaskView, TaskerError> {
        TaskerClient::submit(self, agent, text, bindings, tokens).await
    }
    async fn add(
        &self,
        task: &TaskRef,
        text: SecretText,
        bindings: Vec<BindingRequest>,
        tokens: ForgeTokens,
    ) -> Result<TaskView, TaskerError> {
        TaskerClient::add(self, task, text, bindings, tokens).await
    }
    async fn status(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
        TaskerClient::status(self, task).await
    }
    async fn stop(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
        TaskerClient::stop(self, task).await
    }
    async fn drop(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
        TaskerClient::drop(self, task).await
    }
    async fn stop_all(&self) -> Result<StoppedAllView, TaskerError> {
        TaskerClient::stop_all(self).await
    }
    async fn list_page(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
    ) -> Result<TaskPage, TaskerError> {
        TaskerClient::list_page(self, agent, after).await
    }
    async fn list(&self, agent: &AgentId) -> Result<Vec<TaskView>, TaskerError> {
        TaskerClient::list(self, agent).await
    }
    async fn collect(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
        task: Option<TaskRef>,
    ) -> Result<TaskReportPage, TaskerError> {
        self.collect_from(agent, after, task).await
    }
    fn board_unseen(&self) -> Option<BoardUnseen> {
        self.take_board_unseen()
    }
}

/// The person's Vault login as the session uses it: its expiry, and the tasker's forge tokens
/// for the servers a request binds. A trait so tests can stand in for Vault.
pub(crate) trait TokenSupply {
    /// Unix seconds.
    fn login_expires_at(&self) -> u64;
    async fn tokens(&self, servers: &[&str], now: u64) -> Result<ForgeTokens, String>;
}

impl TokenSupply for crate::agent::ForgeLogins {
    fn login_expires_at(&self) -> u64 {
        self.expires_at
    }
    async fn tokens(&self, servers: &[&str], now: u64) -> Result<ForgeTokens, String> {
        crate::agent::ForgeLogins::tokens(self, servers, now).await
    }
}

#[derive(Debug)]
pub(crate) enum Event {
    Done(Result<Answer, Failure>, Option<BoardUnseen>),
    LoginExpired,
}

/// A verb for the kernel: an op to one agent, the stop of all the person's
/// work, or the agent list.
#[derive(Debug)]
pub(crate) enum Ask {
    Agent(AgentId, Op),
    StopAll,
    Agents,
}

/// The tasker verbs over one tasker client.
pub(crate) struct Kernel<T, S> {
    tasker: T,
    logins: S,
    hints: Hints,
}

pub(crate) struct Hints {
    pub(crate) forges: Option<Vec<Forge>>,
    pub(crate) remotes: Remotes,
}

pub(crate) struct Opening {
    pub(crate) wait: bool,
    pub(crate) input_cap: usize,
    pub(crate) workdir: Workdir,
    pub(crate) notes: Box<dyn std::io::Write + Send>,
}

pub(crate) struct Workdir {
    remotes: Vec<RemoteUrl>,
    note: Option<&'static str>,
    cwd: Option<PathBuf>,
}

pub(crate) const CHECKOUT_UNREADABLE: &str = "this directory's git checkout could not be read (not owned by you, unreadable or malformed): its repository is not bound";

impl Workdir {
    fn of(read: Result<Option<Vec<RemoteUrl>>, Unreadable>) -> Workdir {
        match read {
            Ok(remotes) => Workdir {
                remotes: remotes.unwrap_or_default(),
                note: None,
                cwd: None,
            },
            Err(_) => Workdir {
                remotes: Vec::new(),
                note: Some(CHECKOUT_UNREADABLE),
                cwd: None,
            },
        }
    }

    pub(crate) fn read(cwd: &Path, uid: u32) -> Workdir {
        Workdir {
            cwd: Some(cwd.to_path_buf()),
            ..Workdir::of(maknae_loop::workdir::remotes(cwd, uid))
        }
    }
}

impl<T: Tasker, S: TokenSupply> Kernel<T, S> {
    /// The login is checked first: once it has expired nothing is sent.
    pub(crate) async fn answer(&self, ask: Ask, now: u64) -> Event {
        if crate::agent::login_expired(self.logins.login_expires_at(), now) {
            return Event::LoginExpired;
        }
        let answer = match ask {
            Ask::Agent(agent, op) => self.perform(&agent, op, now).await,
            Ask::StopAll => self
                .tasker
                .stop_all()
                .await
                .map(Answer::StoppedAll)
                .map_err(failure),
            Ask::Agents => self.tasker.agents().await.map_err(failure).map(|roster| {
                let (entries, undecided) =
                    crate::tasking::desk::roster(roster.entries, roster.undecided);
                Answer::Agents { entries, undecided }
            }),
        };
        Event::Done(answer, self.tasker.board_unseen())
    }

    async fn tokens(&self, bindings: &[BindingRequest], now: u64) -> Result<ForgeTokens, Failure> {
        let forges = self.hints.forges.as_deref().unwrap_or_default();
        self.logins
            .tokens(&token_servers(bindings, forges), now)
            .await
            .map_err(|why| Failure::NotSent(Untrusted::new(Zeroizing::new(why))))
    }

    async fn perform(&self, a: &AgentId, op: Op, now: u64) -> Result<Answer, Failure> {
        let t = &self.tasker;
        let answer = match op {
            Op::Collect { after, task } => t.collect(a, after, task).await.map(Answer::Reports),
            Op::Poll { after } => t.list_page(a, after).await.map(Answer::Page),
            Op::ListAll => t.list(a).await.map(Answer::Tasks),
            Op::Submit { text } => {
                let remotes = &self.hints.remotes;
                let chosen = choose(
                    &[&Links, remotes],
                    text.expose(),
                    self.hints.forges.as_deref(),
                    None,
                    Some(ChooseBound::TASK),
                );
                let tokens = self.tokens(&chosen.bindings, now).await?;
                t.submit(a, text, chosen.bindings, tokens)
                    .await
                    .map(|view| {
                        Answer::Submitted(view, chosen.unbound.into_iter().map(unbound).collect())
                    })
            }
            Op::Add { task, text, bound } => {
                let mut chosen = choose(
                    &[&Links],
                    text.expose(),
                    self.hints.forges.as_deref(),
                    None,
                    Some(ChooseBound::TASK),
                );
                chosen
                    .bindings
                    .retain(|BindingRequest::Git(g)| !bound.iter().any(|b| same(b, g)));
                let tokens = self.tokens(&chosen.bindings, now).await?;
                let echo = !chosen.bindings.is_empty() || !chosen.unbound.is_empty();
                t.add(&task, text, chosen.bindings, tokens)
                    .await
                    .map(|view| {
                        if echo {
                            Answer::Added(view, chosen.unbound.into_iter().map(unbound).collect())
                        } else {
                            Answer::View(view)
                        }
                    })
            }
            Op::Stop { task } => t.stop(&task).await.map(Answer::View),
            Op::Drop { task } => t.drop(&task).await.map(Answer::View),
            Op::Status { task } => t.status(&task).await.map(Answer::View),
            Op::StopAll => t.stop_all().await.map(Answer::StoppedAll),
        };
        answer.map_err(failure)
    }

    /// Line mode's: sends each op to `agent` in turn until the session drops its sender.
    async fn serve(
        &self,
        agent: &AgentId,
        ops: mpsc::UnboundedReceiver<Op>,
        events: mpsc::Sender<Event>,
    ) {
        let ask = |op| Ask::Agent(agent.clone(), op);
        self.relay(ops, events, || maknae_io::now_unix().ok(), ask)
            .await;
    }

    /// Sends each ask in turn until the session drops its sender.
    pub(crate) async fn serve_asks(
        &self,
        asks: mpsc::UnboundedReceiver<Ask>,
        events: mpsc::Sender<Event>,
    ) {
        self.relay(asks, events, || maknae_io::now_unix().ok(), |ask| ask)
            .await;
    }

    /// Answers each of `from` in turn, as `ask` makes it. Without a reading of
    /// `clock` the login cannot be judged, so nothing is sent.
    async fn relay<A>(
        &self,
        mut from: mpsc::UnboundedReceiver<A>,
        events: mpsc::Sender<Event>,
        clock: impl Fn() -> Option<u64>,
        ask: impl Fn(A) -> Ask,
    ) {
        while let Some(next) = from.recv().await {
            let event = match clock() {
                Some(now) => self.answer(ask(next), now).await,
                None => Event::Done(Err(Failure::Clock), None),
            };
            if events.send(event).await.is_err() {
                return;
            }
        }
    }
}

fn same(bound: &Binding, asked: &maknae_proto::GitRef) -> bool {
    let Binding::Git(b) = bound;
    b.server == asked.server && b.base == asked.base && b.change == asked.change
}

fn failure(e: TaskerError) -> Failure {
    match e {
        TaskerError::Refused { outcome_unknown } => Failure::Refused { outcome_unknown },
        TaskerError::Unreachable { after_write, .. } => Failure::Unreachable {
            maybe_sent: after_write,
        },
        TaskerError::Protocol(_) => Failure::Unreadable,
    }
}

pub(crate) fn unbound(u: maknae_agent::hints::Unbound) -> maknae_client::Unbound {
    use maknae_agent::hints::{Reason as Why, Subject as Chosen};
    use maknae_client::{Reason, Repo, Subject};
    let untrusted = |text: String| Untrusted::new(Zeroizing::new(text));
    maknae_client::Unbound {
        subject: match u.subject {
            Chosen::Host(host) => Subject::Host(untrusted(host)),
            Chosen::Written(w) => Subject::Written(untrusted(w.as_str().to_owned())),
            Chosen::Ref(g) => Subject::Ref(Repo {
                server: untrusted(g.server),
                base: untrusted(g.base),
                change: g.change,
            }),
            Chosen::More(k) => Subject::More(u32::try_from(k).unwrap_or(u32::MAX)),
        },
        reason: match u.reason {
            Why::UnknownServer => Reason::UnknownServer,
            Why::NotHttps => Reason::NotHttps,
            Why::AmbiguousShorthand => Reason::AmbiguousShorthand,
            Why::AmbiguousForge => Reason::AmbiguousForge,
            Why::OverTheBound => Reason::OverTheBound,
            Why::NotInParent => Reason::NotInParent,
            Why::NoForgeList => Reason::NoForgeList,
            Why::AmbiguousGitlabPath => Reason::AmbiguousGitlabPath,
            Why::NotListed => Reason::NotListed,
        },
    }
}

/// The roster's entry for `name`, or the line that refuses it.
pub(crate) fn admit(roster: &AgentRoster, name: &str) -> Result<(AgentId, Standing), String> {
    let Ok(agent) = AgentId::parse(name) else {
        return Err(text::not_an_agent(name));
    };
    match roster.entries.iter().find(|e| e.agent == name) {
        Some(entry) => match Standing::of(entry.standing) {
            Some(standing) => Ok((agent, standing)),
            None => Err(text::undecided_agent(name)),
        },
        None if roster.undecided > 0 => Err(text::LIST_INCOMPLETE_REFUSAL.into()),
        None => Err(text::not_an_agent(name)),
    }
}

fn roster_failure(e: &TaskerError) -> String {
    match e {
        TaskerError::Refused { .. } => "maknae: the kernel refused the agent list".into(),
        TaskerError::Unreachable { why, .. } => {
            format!("maknae: the kernel could not be reached: {why}")
        }
        TaskerError::Protocol(why) => format!("maknae: {why}"),
    }
}

/// The session's tasker client, its login and its input bound.
struct Plane {
    tasker: TaskerClient,
    logins: crate::agent::ForgeLogins,
    input_cap: usize,
    dir: PathBuf,
}

async fn connect() -> Result<Plane, String> {
    let (dir, document, transport) = crate::cli::cli_config()?;
    let session = crate::login::user_session(&document, &dir)?;
    let (trust, kernel) = crate::cli::kernel_trust(&document)?;
    let input_cap = transport.prompt_max_bytes;
    Ok(Plane {
        tasker: TaskerClient::new(transport, trust, kernel),
        logins: crate::agent::ForgeLogins {
            api: session.api,
            token: session.token,
            expires_at: session.expires_at,
            place: crate::agent::ForgePlace::of(&document),
        },
        input_cap,
        dir,
    })
}

/// The tasker client of a command that needs no Vault login.
fn command_tasker(
    config: impl FnOnce() -> Result<(PathBuf, Document, TransportConfig), String>,
    trust: impl FnOnce(&Document) -> Result<(Arc<ControlTrust>, SanRule), String>,
) -> Result<TaskerClient, String> {
    let (_, document, transport) = config()?;
    let (trust, kernel) = trust(&document)?;
    Ok(TaskerClient::new(transport, trust, kernel))
}

pub(crate) async fn run_list() -> ExitCode {
    run_list_in(crate::cli::cli_config, crate::cli::kernel_trust).await
}

pub(crate) async fn run_list_in(
    config: impl FnOnce() -> Result<(PathBuf, Document, TransportConfig), String>,
    trust: impl FnOnce(&Document) -> Result<(Arc<ControlTrust>, SanRule), String>,
) -> ExitCode {
    let tasker = match command_tasker(config, trust) {
        Ok(tasker) => tasker,
        Err(e) => {
            errln!("maknae: {e}");
            return ExitCode::FAILURE;
        }
    };
    let roster = tasker.all_agents().await;
    match roster {
        Ok(roster) => print_list(&mut std::io::stdout().lock(), &roster),
        Err(e) => {
            errln!("{}", roster_failure(&e));
            ExitCode::FAILURE
        }
    }
}

/// `maknae stop-all`: the stop `/stop all` sends, with no agent session open.
pub(crate) async fn run_stop_all() -> ExitCode {
    run_stop_all_in(crate::cli::cli_config, crate::cli::kernel_trust).await
}

pub(crate) async fn run_stop_all_in(
    config: impl FnOnce() -> Result<(PathBuf, Document, TransportConfig), String>,
    trust: impl FnOnce(&Document) -> Result<(Arc<ControlTrust>, SanRule), String>,
) -> ExitCode {
    let tasker = match command_tasker(config, trust) {
        Ok(tasker) => tasker,
        Err(e) => {
            errln!("maknae: {e}");
            return ExitCode::FAILURE;
        }
    };
    let stopped = tasker.stop_all().await;
    print_stopped_all(
        &mut std::io::stdout().lock(),
        &mut std::io::stderr(),
        stopped,
    )
}

fn print_stopped_all(
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
    stopped: Result<StoppedAllView, TaskerError>,
) -> ExitCode {
    let failed = |why: Option<&str>| match why {
        Some(why) => format!("maknae: {}: {why}", text::STOP_ALL_UNKNOWN),
        None => format!("maknae: {}", text::STOP_ALL_UNKNOWN),
    };
    let said = match &stopped {
        Ok(all) => {
            let written = text::stopped_all_lines(all)
                .iter()
                .try_for_each(|line| writeln!(out, "{line}"))
                .and_then(|()| out.flush());
            return match written {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    let _ = writeln!(err, "maknae: the stop's outcome could not be written: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Err(TaskerError::Refused { .. }) => failed(None),
        Err(TaskerError::Unreachable { why, .. } | TaskerError::Protocol(why)) => failed(Some(why)),
    };
    let _ = writeln!(err, "{said}");
    ExitCode::FAILURE
}

fn print_list(out: &mut impl std::io::Write, roster: &AgentRoster) -> ExitCode {
    let written = text::agent_list_lines(&roster.entries, roster.undecided)
        .iter()
        .try_for_each(|line| writeln!(out, "{line}"))
        .and_then(|()| out.flush());
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            errln!("maknae: the agent list could not be written: {e}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) async fn run_session(name: &str, wait: bool) -> ExitCode {
    let plane = match connect().await {
        Ok(plane) => plane,
        Err(e) => {
            errln!("maknae: {e}");
            return ExitCode::FAILURE;
        }
    };
    let screen = both_terminals();
    let io = if screen {
        Io::Screen(Box::new(Session::enter), plane.skin())
    } else {
        match Lines::stdio(plane.input_cap) {
            Ok(lines) => Io::Plain(lines),
            Err(e) => {
                errln!("maknae: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    let opening = plane.opening(wait);
    let (end, left) = open(plane.tasker, plane.logins, name, opening, io).await;
    for line in left.lines(ending_agent(screen, name)) {
        errln!("maknae: {line}");
    }
    end.exit_code()
}

/// The agent the ending of `maknae agent NAME` names: none after the screen,
/// which may have tasked every agent.
fn ending_agent(screen: bool, name: &str) -> Option<&str> {
    (!screen).then_some(name)
}

const NO_SESSION: &str = "maknae: no session was opened; maknae --help lists the other commands";

/// `maknae` alone on a terminal: the session over every agent, with nobody addressed.
pub(crate) async fn run_bare() -> ExitCode {
    let plane = match connect().await {
        Ok(plane) => plane,
        Err(e) => {
            errln!("maknae: {e}");
            errln!("{NO_SESSION}");
            return ExitCode::FAILURE;
        }
    };
    let (opening, skin) = (plane.opening(false), plane.skin());
    let enter: Enter = Box::new(Session::enter);
    let (end, left) = open_bare(plane.tasker, plane.logins, opening, enter, skin).await;
    for line in left.lines(None) {
        errln!("maknae: {line}");
    }
    end.exit_code()
}

impl Plane {
    fn skin(&self) -> Skin {
        let home = maknae_io::session_home();
        let home = home.as_deref().and_then(Path::to_str);
        skin(&self.dir, home, Env::read())
    }

    fn opening(&self, wait: bool) -> Opening {
        let workdir = match std::env::current_dir() {
            Ok(cwd) => Workdir::read(&cwd, nix::unistd::geteuid().as_raw()),
            Err(_) => Workdir::of(Ok(None)),
        };
        Opening {
            wait,
            input_cap: self.input_cap,
            workdir,
            notes: Box::new(std::io::stderr()),
        }
    }
}

pub(crate) type Enter = Box<dyn FnOnce() -> Result<Session, TermError>>;

pub(crate) enum Io {
    Screen(Enter, Skin),
    Plain(Lines),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    Left,
    Signal(i32),
    Failed,
}

impl End {
    fn exit_code(&self) -> ExitCode {
        match self {
            End::Left => ExitCode::SUCCESS,
            End::Signal(signal) => ExitCode::from(crate::agent::interrupted_status(*signal)),
            End::Failed => ExitCode::FAILURE,
        }
    }
}

/// What a session left behind when it ended: a steering request sent and not
/// answered, requests never sent, and requests the kernel did not take.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Left {
    cut: bool,
    unsent: usize,
    not_taken: usize,
}

impl Left {
    fn of(book: &session::Session) -> Left {
        Left {
            cut: book.steering_in_flight(),
            unsent: book.unsent(),
            not_taken: book.not_taken(),
        }
    }

    pub(crate) fn of_desk(desk: &Desk) -> Left {
        Left {
            cut: desk.steering_in_flight(),
            unsent: desk.unsent(),
            not_taken: desk.not_taken(),
        }
    }

    /// A session that left anything behind did not end cleanly.
    pub(crate) fn end(&self, end: End) -> End {
        match end {
            End::Left if self.cut || self.unsent > 0 || self.not_taken > 0 => End::Failed,
            end => end,
        }
    }

    /// The lines naming what was left; a screen session's name no agent.
    fn lines(&self, agent: Option<&str>) -> Vec<String> {
        let mut lines = Vec::new();
        if self.cut {
            lines.push(CUT_OFF.to_owned());
        }
        if self.unsent > 0 {
            lines.push(text::not_sent(self.unsent, agent.unwrap_or(text::AN_AGENT)));
        }
        if self.not_taken > 0 {
            lines.push(text::not_taken(self.not_taken));
        }
        lines
    }
}

/// The agent list read at the start, or `None` once its failure is said.
async fn read_roster<T: Tasker>(tasker: &T) -> Option<AgentRoster> {
    match tasker.agents().await {
        Ok(roster) => Some(roster),
        Err(e) => {
            errln!("{}", roster_failure(&e));
            None
        }
    }
}

fn banner_valid(roster: &AgentRoster) -> bool {
    match roster.banner.as_ref().map(maknae_proto::check_banner) {
        Some(Err(e)) => {
            errln!("maknae: the kernel's banner is not valid ({e}); the session was not opened");
            false
        }
        Some(Ok(())) | None => true,
    }
}

/// What a session reads once it may open: the tool catalog, and the checkout
/// it started in, whose note is said once.
async fn ready<T: Tasker, S: TokenSupply>(
    tasker: T,
    logins: S,
    workdir: Workdir,
    notes: &mut Box<dyn std::io::Write + Send>,
) -> (Kernel<T, S>, Option<PathBuf>) {
    let forges = tasker.forges().await.ok();
    if let Some(note) = workdir.note {
        crate::stderr::line(notes, format_args!("maknae: {note}"));
    }
    let kernel = Kernel {
        tasker,
        logins,
        hints: Hints {
            forges,
            remotes: Remotes(workdir.remotes),
        },
    };
    (kernel, workdir.cwd)
}

fn facts_of<T, S>(kernel: &Kernel<T, S>, cwd: Option<&Path>) -> crate::screen::tui::view::Facts {
    crate::session_screen::facts(cwd, maknae_io::session_home().as_deref(), &kernel.hints)
}

/// Checks `name` against the agent list and runs the session: on a terminal
/// over every agent, addressed to `name`; without one, with `name` alone.
pub(crate) async fn open<T: Tasker, S: TokenSupply>(
    tasker: T,
    logins: S,
    name: &str,
    opening: Opening,
    io: Io,
) -> (End, Left) {
    let Opening {
        wait,
        input_cap,
        workdir,
        mut notes,
    } = opening;
    let refused = (End::Failed, Left::default());
    let Some(roster) = read_roster(&tasker).await else {
        return refused;
    };
    let (agent, standing) = match admit(&roster, name) {
        Ok(admitted) => admitted,
        Err(refusal) => {
            errln!("{refusal}");
            return refused;
        }
    };
    if !banner_valid(&roster) {
        return refused;
    }
    let (kernel, cwd) = ready(tasker, logins, workdir, &mut notes).await;
    match io {
        Io::Screen(enter, skin) => {
            let facts = facts_of(&kernel, cwd.as_deref());
            let address = Some(agent.as_str());
            crate::session_screen::full_screen(
                &kernel, roster, address, input_cap, facts, enter, skin,
            )
            .await
        }
        Io::Plain(mut lines) => plain(&kernel, &agent, standing, wait, &mut lines).await,
    }
}

/// Runs the session over every agent with nobody addressed, whatever the
/// agent list holds.
pub(crate) async fn open_bare<T: Tasker, S: TokenSupply>(
    tasker: T,
    logins: S,
    opening: Opening,
    enter: Enter,
    skin: Skin,
) -> (End, Left) {
    let Opening {
        input_cap,
        workdir,
        mut notes,
        ..
    } = opening;
    let refused = || {
        errln!("{NO_SESSION}");
        (End::Failed, Left::default())
    };
    let Some(roster) = read_roster(&tasker).await else {
        return refused();
    };
    if !banner_valid(&roster) {
        return refused();
    }
    let (kernel, cwd) = ready(tasker, logins, workdir, &mut notes).await;
    let facts = facts_of(&kernel, cwd.as_deref());
    crate::session_screen::full_screen(&kernel, roster, None, input_cap, facts, enter, skin).await
}

pub(crate) fn ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Sends the book's next due op, if any.
fn pump(
    book: &mut session::Session,
    ops: &mpsc::UnboundedSender<Op>,
    now: u64,
    conv: &mut Conversation,
) {
    if let Some(op) = book.next_op(now, conv) {
        if ops.send(op).is_err() {
            book.done(Err(Failure::Unreachable { maybe_sent: false }), now, conv);
        }
    }
}

fn apply(book: &mut session::Session, event: Event, now: u64, conv: &mut Conversation) {
    match event {
        Event::Done(answer, unseen) => {
            book.done(answer, now, conv);
            if let Some(unseen) = unseen {
                book.unseen(unseen, conv);
            }
        }
        Event::LoginExpired => book.stop(conv),
    }
}

/// Writes every entry after `printed` but the person's own requests, and
/// counts it seen.
fn print_new(
    conv: &mut Conversation,
    words: &Words,
    printed: &mut Option<EntryId>,
    lines: &mut Lines,
) -> Result<(), TermError> {
    let mut at = match *printed {
        Some(p) if conv.has(p) => conv.next(p),
        _ => conv.first(),
    };
    while let Some(id) = at {
        if !matches!(conv.body(id), Some(Body::Request { .. })) {
            let (entry, _) = entry_text(conv, words, id);
            lines.write_line(&entry)?;
        }
        conv.seen(id, id);
        *printed = Some(id);
        at = conv.next(id);
    }
    Ok(())
}

/// The text entry `id` shows, in one zeroizing buffer allocated at its length,
/// and where it was allocated.
fn entry_text(conv: &Conversation, words: &Words, id: EntryId) -> (Zeroizing<String>, Alloc) {
    let mut len = 0;
    shown(conv, words, id, &mut |piece| {
        len += piece.len();
        Flow::More
    });
    let mut text = Zeroizing::new(String::with_capacity(len));
    let at = alloc_of(&text, text.capacity());
    shown(conv, words, id, &mut |piece| {
        text.push_str(piece);
        Flow::More
    });
    (text, at)
}

async fn plain<T: Tasker, S: TokenSupply>(
    kernel: &Kernel<T, S>,
    agent: &AgentId,
    standing: Standing,
    wait: bool,
    lines: &mut Lines,
) -> (End, Left) {
    let mut ending = match Ending::register() {
        Ok(ending) => ending,
        Err(e) => {
            errln!("maknae: {e}");
            return (End::Failed, Left::default());
        }
    };
    let mut book = session::Session::new(agent.as_str(), standing, true);
    let end = plain_lines(kernel, agent, &mut book, wait, lines, &mut ending).await;
    let left = Left::of(&book);
    (left.end(end), left)
}

/// What a session without a screen says on stderr as it happens: the connection
/// changing and a task put on hold, each once.
struct Said {
    link: &'static str,
    held: Vec<u32>,
}

impl Said {
    fn new() -> Said {
        Said {
            link: text::CONNECTING,
            held: Vec::new(),
        }
    }

    fn say(&mut self, book: &session::Session, lines: &mut Lines) -> Result<(), TermError> {
        let link = book.link();
        if link != self.link {
            let first = self.link == text::CONNECTING && link == text::CONNECTED;
            self.link = link;
            if !first {
                lines.say(&format!("maknae: {} · {link}", book.agent()))?;
            }
        }
        let held = book.held();
        for n in held.iter().filter(|n| !self.held.contains(n)) {
            lines.say(&format!(
                "maknae: {} #{n} {}",
                book.agent(),
                text::held_line()
            ))?;
        }
        self.held = held;
        Ok(())
    }
}

async fn plain_lines<T: Tasker, S: TokenSupply>(
    kernel: &Kernel<T, S>,
    agent: &AgentId,
    book: &mut session::Session,
    wait: bool,
    lines: &mut Lines,
    ending: &mut Ending,
) -> End {
    let (op_tx, op_rx) = mpsc::unbounded_channel();
    let (event_tx, mut event_rx) = mpsc::channel(4);
    let serve = kernel.serve(agent, op_rx, event_tx);
    tokio::pin!(serve);
    let start = Instant::now();
    let mut conv = Conversation::for_prompt_ceiling(maknae_config::PROMPT_MAX_CEILING);
    let mut said = Said::new();
    let mut printed = None;
    let (mut ended, mut bye, mut served) = (false, false, false);
    loop {
        let now = ms(start);
        pump(book, &op_tx, now, &mut conv);
        let shown = print_new(&mut conv, book.words(), &mut printed, lines)
            .and_then(|()| said.say(book, lines));
        if let Err(e) = shown {
            errln!("maknae: {e}");
            return End::Failed;
        }
        if ended && book.settled(wait && !bye) {
            return if book.stopped() {
                End::Failed
            } else {
                End::Left
            };
        }
        if ended {
            book.hurry();
        }
        tokio::select! {
            line = lines.next_line(), if !ended && !book.busy() => match line {
                Ok(Line::Text(text)) => {
                    if book.enter(text, ms(start), &mut conv) == Entered::Leave {
                        (ended, bye) = (true, true);
                    }
                }
                Ok(Line::Refused) => {}
                Ok(Line::End) => ended = true,
                Err(e) => {
                    errln!("maknae: {e}");
                    return End::Failed;
                }
            },
            Some(event) = event_rx.recv() => apply(book, event, ms(start), &mut conv),
            () = tokio::time::sleep(PLAIN_TICK) => {
                book.tick(ms(start), &mut conv);
            }
            () = &mut serve, if !served => served = true,
            signal = ending.next() => return End::Signal(signal),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_proto::{AgentEntry, AgentStanding, BannerSpec, TaskId, TaskReportView, TaskState};
    use maknae_vault::VaultApi;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    const BOUND: Duration = Duration::from_secs(20);

    #[derive(Default)]
    struct State {
        calls: Vec<&'static str>,
        tasks: Vec<TaskView>,
        reports: Vec<TaskReportView>,
        seq: u64,
        report_with: Option<&'static str>,
        refuse_submit: bool,
        forges: Option<Vec<Forge>>,
        submitted: Vec<Vec<BindingRequest>>,
        added: Vec<Vec<BindingRequest>>,
        tokens: Vec<ForgeTokens>,
        /// Every collect waits while this is set.
        hold: bool,
        holding: bool,
        unreachable: bool,
        count: Option<BoardUnseen>,
        kept: Option<BoardUnseen>,
        collected: Vec<(String, Option<TaskCursor>, Option<TaskRef>)>,
        /// Each submit's agent and text.
        given: Vec<(String, String)>,
        /// Agents the list names from the next read on.
        joined: Vec<AgentEntry>,
    }

    #[derive(Clone)]
    struct Fake {
        roster: AgentRoster,
        state: Arc<Mutex<State>>,
    }

    impl Fake {
        fn new(entries: &[(&str, AgentStanding)], undecided: u32) -> Fake {
            Fake {
                roster: AgentRoster {
                    entries: entries
                        .iter()
                        .map(|(agent, standing)| AgentEntry {
                            agent: (*agent).into(),
                            standing: *standing,
                            waiting: 0,
                            board: false,
                        })
                        .collect(),
                    undecided,
                    banner: None,
                },
                state: Arc::default(),
            }
        }

        fn calls(&self) -> Vec<&'static str> {
            self.state.lock().unwrap().calls.clone()
        }

        fn note(&self, name: &'static str) {
            self.state.lock().unwrap().calls.push(name);
        }

        fn call(&self, name: &'static str) -> std::sync::MutexGuard<'_, State> {
            let mut state = self.state.lock().unwrap();
            state.calls.push(name);
            state
        }

        fn set(&self, f: impl FnOnce(&mut State)) {
            f(&mut self.state.lock().unwrap());
        }

        fn hold_collects(&self) {
            self.set(|s| s.hold = true);
        }

        /// Waits up to [`BOUND`] for a collect to be held.
        fn held_collect(&self) {
            let deadline = std::time::Instant::now() + BOUND;
            while !self.state.lock().unwrap().holding {
                assert!(std::time::Instant::now() < deadline, "no collect was held");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        async fn gate(&self) {
            loop {
                {
                    let mut s = self.state.lock().unwrap();
                    if !s.hold {
                        s.holding = false;
                        return;
                    }
                    s.holding = true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// Reports are numbered on their own, as the kernel numbers them.
    const REPORTS_FROM: u64 = 1000;

    fn view(seq: u64, state: TaskState) -> TaskView {
        view_of("hobi", seq, state)
    }

    fn view_of(agent: &str, seq: u64, state: TaskState) -> TaskView {
        TaskView {
            task: TaskRef::from_id(&TaskId([seq as u8; 16])),
            agent: agent.into(),
            state,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(seq),
            bindings: vec![],
            reach: vec![],
        }
    }

    impl Tasker for Fake {
        async fn agents(&self) -> Result<AgentRoster, TaskerError> {
            let s = self.call("agents");
            let mut roster = self.roster.clone();
            roster.entries.extend(s.joined.iter().cloned());
            for entry in &mut roster.entries {
                let waiting = s.reports.iter().filter(|r| r.agent == entry.agent).count();
                entry.waiting = u32::try_from(waiting).unwrap();
            }
            Ok(roster)
        }
        async fn forges(&self) -> Result<Vec<Forge>, TaskerError> {
            self.note("forges");
            self.state
                .lock()
                .unwrap()
                .forges
                .clone()
                .ok_or(TaskerError::Refused {
                    outcome_unknown: false,
                })
        }
        async fn submit(
            &self,
            agent: &AgentId,
            text: SecretText,
            bindings: Vec<BindingRequest>,
            tokens: ForgeTokens,
        ) -> Result<TaskView, TaskerError> {
            let mut s = self.call("submit");
            s.given.push((agent.as_str().into(), text.expose().into()));
            s.submitted.push(bindings);
            s.tokens.push(tokens);
            if s.refuse_submit {
                return Err(TaskerError::Refused {
                    outcome_unknown: false,
                });
            }
            s.seq += 1;
            let seq = s.seq;
            let mut v = view_of(agent.as_str(), seq, TaskState::Working);
            if let Some(text) = s.report_with {
                v.state = TaskState::Reported;
                s.reports.push(TaskReportView {
                    task: v.task.clone(),
                    agent: agent.as_str().into(),
                    close: None,
                    text: SecretText::from(Zeroizing::new(text.into())),
                    at_secs: 0,
                    cursor: TaskCursor::from_seq(REPORTS_FROM + seq),
                });
            }
            s.tasks.push(v.clone());
            Ok(v)
        }
        async fn add(
            &self,
            task: &TaskRef,
            _: SecretText,
            bindings: Vec<BindingRequest>,
            tokens: ForgeTokens,
        ) -> Result<TaskView, TaskerError> {
            let mut s = self.call("add");
            s.added.push(bindings);
            s.tokens.push(tokens);
            let mut v = view(1, TaskState::Working);
            v.task = task.clone();
            Ok(v)
        }
        async fn status(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
            let mut s = self.call("status");
            let Some(count) = s.count else {
                return Err(TaskerError::Protocol("unused".into()));
            };
            s.kept = Some(count);
            let v = s.tasks.iter().find(|t| t.task == *task).cloned();
            v.ok_or(TaskerError::Protocol("no such task".into()))
        }
        async fn stop(&self, _: &TaskRef) -> Result<TaskView, TaskerError> {
            self.note("stop");
            Err(TaskerError::Protocol("unused".into()))
        }
        async fn stop_all(&self) -> Result<StoppedAllView, TaskerError> {
            let mut s = self.call("stop_all");
            let mut stopped = 0;
            for t in s.tasks.iter_mut().filter(|t| t.state == TaskState::Working) {
                t.state = TaskState::Closed;
                t.close = Some(maknae_proto::TaskClose::Stopped);
                stopped += 1;
            }
            Ok(StoppedAllView {
                stopped,
                dropped: 0,
                aborted: 0,
                applied: false,
            })
        }
        async fn drop(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
            let mut s = self.call("drop");
            let at = s.tasks.iter().position(|t| t.task == *task);
            let Some(at) = at else {
                return Err(TaskerError::Refused {
                    outcome_unknown: true,
                });
            };
            let mut v = s.tasks.remove(at);
            v.state = TaskState::Closed;
            v.close = Some(maknae_proto::TaskClose::Dropped);
            Ok(v)
        }
        async fn list_page(
            &self,
            agent: &AgentId,
            after: Option<TaskCursor>,
        ) -> Result<TaskPage, TaskerError> {
            let s = self.call("list_page");
            if s.unreachable {
                return Err(TaskerError::Unreachable {
                    after_write: false,
                    why: "test".into(),
                });
            }
            let after = after.map_or(0, |a| a.seq());
            let entries = s
                .tasks
                .iter()
                .filter(|t| t.agent == agent.as_str() && t.cursor.seq() > after)
                .cloned()
                .collect();
            Ok(TaskPage {
                entries,
                next: None,
            })
        }
        async fn list(&self, agent: &AgentId) -> Result<Vec<TaskView>, TaskerError> {
            let s = self.call("list");
            Ok(s.tasks
                .iter()
                .filter(|t| t.agent == agent.as_str())
                .cloned()
                .collect())
        }
        async fn collect(
            &self,
            agent: &AgentId,
            after: Option<TaskCursor>,
            task: Option<TaskRef>,
        ) -> Result<TaskReportPage, TaskerError> {
            self.gate().await;
            let mut s = self.call("collect");
            s.collected
                .push((agent.as_str().into(), after.clone(), task.clone()));
            if s.unreachable {
                return Err(TaskerError::Unreachable {
                    after_write: false,
                    why: "test".into(),
                });
            }
            let named = |r: &TaskReportView| {
                r.agent == agent.as_str() && task.as_ref().is_none_or(|t| *t == r.task)
            };
            if let Some(after) = after {
                let upto = after.seq();
                let gone: Vec<TaskRef> = s
                    .reports
                    .iter()
                    .filter(|r| named(r) && r.cursor.seq() <= upto)
                    .map(|r| r.task.clone())
                    .collect();
                s.reports.retain(|r| !gone.contains(&r.task));
                s.tasks.retain(|t| !gone.contains(&t.task));
            }
            Ok(TaskReportPage {
                entries: s.reports.iter().filter(|r| named(r)).cloned().collect(),
                next: None,
            })
        }
        fn board_unseen(&self) -> Option<BoardUnseen> {
            self.state.lock().unwrap().kept.take()
        }
    }

    fn now() -> u64 {
        maknae_io::now_unix().unwrap()
    }

    /// A login with no forge tokens behind it, expiring when the test says.
    #[derive(Clone)]
    struct NoLogins(Arc<AtomicU64>);

    impl NoLogins {
        fn until(expires_at: u64) -> NoLogins {
            NoLogins(Arc::new(AtomicU64::new(expires_at)))
        }

        fn lasting() -> NoLogins {
            NoLogins::until(u64::MAX)
        }

        fn expire(&self) {
            self.0.store(0, Ordering::SeqCst);
        }
    }

    impl TokenSupply for NoLogins {
        fn login_expires_at(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }

        async fn tokens(&self, servers: &[&str], _: u64) -> Result<ForgeTokens, String> {
            match servers {
                [] => Ok(ForgeTokens::default()),
                _ => Err(format!("no forge login in this test for {servers:?}")),
            }
        }
    }

    /// The real seal over a scripted Vault: each read answers `status`, or a wrapping token.
    struct Logins {
        key: maknae_seal::SealPrivateKey,
        status: Option<u16>,
        asked: Mutex<Vec<String>>,
    }

    impl Logins {
        fn new(status: Option<u16>) -> Logins {
            maknae_crypto::init().unwrap();
            Logins {
                key: maknae_seal::SealPrivateKey::generate().unwrap(),
                status,
                asked: Mutex::default(),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }

        fn opens(&self, token: &maknae_proto::SealedForgeToken, path: &str) -> Vec<u8> {
            let aad = maknae_seal::SealAad::forge(&maknae_seal::ForgeSealContext {
                purpose: maknae_seal::ForgePurpose::TaskerReach,
                nonce: token.nonce(),
                server: token.server(),
                expected_path: path,
                key_field: "token",
            })
            .unwrap();
            maknae_seal::open(&self.key, &aad, token.sealed().as_bytes())
                .unwrap()
                .to_vec()
        }
    }

    impl TokenSupply for Logins {
        fn login_expires_at(&self) -> u64 {
            u64::MAX
        }

        async fn tokens(&self, servers: &[&str], now: u64) -> Result<ForgeTokens, String> {
            let key = crate::agent::ForgeKeyContext {
                kv_mount: "maknae-kv",
                user_prefix: "maknae/users",
                username: "alice",
                seal_key: self.key.public_key(),
                expires_at: u64::MAX,
            };
            crate::agent::forge_tokens(&key, servers, now, |path| {
                self.asked.lock().unwrap().push(path.clone());
                let status = self.status;
                async move {
                    match status {
                        Some(status) => Err(maknae_vault::VaultError::VaultStatus {
                            op: "read",
                            status,
                            hint: "",
                        }),
                        None => Ok(maknae_vault::WrappedSecret {
                            token: maknae_io::MaknaeSecret::vault_token(Zeroizing::new(
                                "hvs.forge-wrap-sentinel-168".into(),
                            ))
                            .unwrap(),
                            ttl: Duration::from_secs(60),
                            creation_path: format!("maknae-kv/data/{path}"),
                            creation_time: "2026-11-23T00:00:00Z".into(),
                        }),
                    }
                }
            })
            .await
        }
    }

    fn no_hints() -> Hints {
        Hints {
            forges: None,
            remotes: Remotes(Vec::new()),
        }
    }

    fn github() -> Forge {
        Forge {
            host: "github.com".into(),
            provider: maknae_config::ForgeProvider::Github,
        }
    }

    fn git(server: &str, base: &str, change: Option<u64>) -> BindingRequest {
        BindingRequest::Git(maknae_proto::GitRef {
            server: server.into(),
            base: base.into(),
            change,
        })
    }

    fn remote_of(url: &str) -> Remotes {
        let config = format!("[remote \"origin\"]\nurl = {url}\n");
        Remotes(maknae_agent::hints::git_config_remotes(config.as_bytes()).unwrap())
    }

    fn submit_op(prompt: &str) -> Op {
        Op::Submit {
            text: SecretText::from(Zeroizing::new(prompt.into())),
        }
    }

    #[test]
    fn every_unbound_subject_and_reason_converts_to_its_namesake() {
        use crate::tasking::testing::untrusted;
        use maknae_agent::hints as chosen;
        use maknae_client::{Reason, Repo, Subject};
        let repo = |change| {
            (
                chosen::Subject::Ref(maknae_proto::GitRef {
                    server: "github.com".into(),
                    base: "o/r".into(),
                    change,
                }),
                Subject::Ref(Repo {
                    server: untrusted("github.com"),
                    base: untrusted("o/r"),
                    change,
                }),
            )
        };
        let mut subjects = vec![
            (
                chosen::Subject::Host("evil.example".into()),
                Subject::Host(untrusted("evil.example")),
            ),
            (
                chosen::Subject::Written("o/r#5".into()),
                Subject::Written(untrusted("o/r#5")),
            ),
            repo(Some(9)),
            repo(None),
            (chosen::Subject::More(9960), Subject::More(9960)),
        ];
        if let Ok(over) = usize::try_from(u64::from(u32::MAX) + 1) {
            subjects.push((chosen::Subject::More(over), Subject::More(u32::MAX)));
        }
        let reasons = [
            (chosen::Reason::UnknownServer, Reason::UnknownServer),
            (chosen::Reason::NotHttps, Reason::NotHttps),
            (
                chosen::Reason::AmbiguousShorthand,
                Reason::AmbiguousShorthand,
            ),
            (chosen::Reason::AmbiguousForge, Reason::AmbiguousForge),
            (chosen::Reason::OverTheBound, Reason::OverTheBound),
            (chosen::Reason::NotInParent, Reason::NotInParent),
            (chosen::Reason::NoForgeList, Reason::NoForgeList),
            (
                chosen::Reason::AmbiguousGitlabPath,
                Reason::AmbiguousGitlabPath,
            ),
            (chosen::Reason::NotListed, Reason::NotListed),
        ];
        for (from, to) in &subjects {
            for (why, named) in reasons {
                let got = unbound(chosen::Unbound {
                    subject: from.clone(),
                    reason: why,
                });
                let want = maknae_client::Unbound {
                    subject: to.clone(),
                    reason: named,
                };
                assert_eq!(got, want);
            }
        }
    }

    #[tokio::test]
    async fn perform_submits_the_hinted_bindings_and_returns_the_unbound() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let kernel = Kernel {
            tasker: fake.clone(),
            logins: Logins::new(None),
            hints: Hints {
                forges: Some(vec![github()]),
                remotes: remote_of("git@github.com:darkhonor/maknae.git"),
            },
        };
        let prompt = "review https://github.com/o/r/pull/7 and https://elsewhere.example/x/y";
        let Ok(Answer::Submitted(_, unbound)) =
            kernel.perform(&agent(), submit_op(prompt), now()).await
        else {
            panic!("not submitted");
        };
        assert_eq!(
            fake.state.lock().unwrap().submitted,
            [vec![
                git("github.com", "o/r", Some(7)),
                git("github.com", "darkhonor/maknae", None),
            ]]
        );
        assert_eq!(unbound.len(), 1, "{unbound:?}");
        assert_eq!(unbound[0].reason, maknae_client::Reason::UnknownServer);
    }

    fn forge(host: &str, provider: maknae_config::ForgeProvider) -> Forge {
        Forge {
            host: host.into(),
            provider,
        }
    }

    fn bound_kernel<S: TokenSupply>(fake: &Fake, logins: S) -> Kernel<Fake, S> {
        use maknae_config::ForgeProvider::{Github, Gitlab};
        Kernel {
            tasker: fake.clone(),
            logins,
            hints: Hints {
                forges: Some(vec![
                    github(),
                    forge("ghe.example:8443", Github),
                    forge("gitlab.lab.local:8443", Gitlab),
                ]),
                remotes: Remotes(Vec::new()),
            },
        }
    }

    const BOUND_PROMPT: &str = "review https://github.com/o/r/pull/7, https://github.com/o/s, \
        https://gitlab.lab.local:8443/g/p/-/merge_requests/3 and https://ghe.example:8443/o/t/pull/2";

    #[tokio::test]
    async fn submit_seals_one_token_per_github_server_and_none_for_gitlab() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let kernel = bound_kernel(&fake, Logins::new(None));
        let answer = kernel
            .perform(&agent(), submit_op(BOUND_PROMPT), now())
            .await;
        assert!(matches!(answer, Ok(Answer::Submitted(..))), "{answer:?}");
        let state = fake.state.lock().unwrap();
        assert_eq!(
            state.submitted,
            [vec![
                git("github.com", "o/r", Some(7)),
                git("github.com", "o/s", None),
                git("gitlab.lab.local:8443", "g/p", Some(3)),
                git("ghe.example:8443", "o/t", Some(2)),
            ]]
        );
        let paths = [
            "maknae/users/alice/forges/github.com",
            "maknae/users/alice/forges/ghe.example_8443",
        ];
        assert_eq!(kernel.logins.asked(), paths);
        let tokens = state.tokens[0].as_slice();
        let servers: Vec<_> = tokens.iter().map(|t| t.server()).collect();
        assert_eq!(servers, ["github.com", "ghe.example:8443"]);
        for (token, path) in tokens.iter().zip(paths) {
            assert_eq!(
                kernel.logins.opens(token, path),
                b"hvs.forge-wrap-sentinel-168"
            );
        }
    }

    #[tokio::test]
    async fn a_missing_login_refuses_before_submitting_and_names_the_command() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let kernel = bound_kernel(&fake, Logins::new(Some(404)));
        let answer = kernel
            .perform(&agent(), submit_op(BOUND_PROMPT), now())
            .await;
        let Err(Failure::NotSent(why)) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(
            why,
            Untrusted::from(
                "no forge login is stored for github.com: run `maknae forge login github.com`, then retry"
            )
        );
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        let gitlab_only = "see https://gitlab.lab.local:8443/g/p/-/merge_requests/3";
        let answer = kernel
            .perform(&agent(), submit_op(gitlab_only), now())
            .await;
        assert!(matches!(answer, Ok(Answer::Submitted(..))), "{answer:?}");
        assert!(fake.state.lock().unwrap().tokens[0].is_empty());
    }

    #[tokio::test]
    async fn submit_runs_no_program() {
        use maknae_io::program::Program;
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let kernel = bound_kernel(&fake, Logins::new(None));
        assert!(kernel
            .perform(&agent(), submit_op(BOUND_PROMPT), now())
            .await
            .is_ok());
        let paths: Vec<_> = Program::ALL
            .iter()
            .map(|p| p.path().to_str().unwrap())
            .collect();
        assert_eq!(
            paths,
            [
                "/usr/bin/systemd-creds",
                "/usr/bin/setfacl",
                "/usr/bin/getfacl",
                "/usr/sbin/restorecon",
                "/usr/sbin/apparmor_parser",
                "/usr/sbin/usermod",
                "/usr/sbin/dseditgroup",
                "/usr/bin/sudo",
                "/usr/bin/env",
                "/usr/bin/id",
                "/usr/bin/security",
                "/usr/bin/codesign",
                "/bin/chmod",
                "/bin/ls",
                "/usr/bin/systemctl",
                "/bin/launchctl",
                "/usr/bin/stat",
                "/usr/sbin/nft",
                "/usr/bin/pgrep",
                "/usr/bin/podman",
                "/usr/bin/cosign",
                "/usr/bin/maknae-launch",
                "/usr/libexec/maknae/maknae-selinux-ports.sh",
                "/.maknae/maknae-confine",
                "/usr/bin/setpriv",
            ]
        );
    }

    #[tokio::test]
    async fn add_binds_links_in_its_text_and_seals_their_tokens() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let kernel = bound_kernel(&fake, Logins::new(None));
        let already = Binding::Git(maknae_proto::GitBinding {
            server: "github.com".into(),
            base: "o/r".into(),
            head: Some("o/r-fork".into()),
            change: Some(7),
        });
        let task = TaskRef::from_id(&TaskId([9; 16]));
        let add = |text: &str| Op::Add {
            task: task.clone(),
            text: SecretText::from(Zeroizing::new(text.into())),
            bound: vec![already.clone()],
        };
        let answer = kernel
            .perform(
                &agent(),
                add("also https://github.com/o/r/pull/7 and https://ghe.example:8443/o/t/pull/2 and https://elsewhere.example/x/y"),
                now(),
            )
            .await;
        let Ok(Answer::Added(view, unbound)) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(view.task, task);
        assert_eq!(unbound.len(), 1, "{unbound:?}");
        assert!(matches!(
            kernel
                .perform(&agent(), add("just more words"), now())
                .await,
            Ok(Answer::View(_))
        ));
        let state = fake.state.lock().unwrap();
        assert_eq!(
            state.added,
            [vec![git("ghe.example:8443", "o/t", Some(2))], vec![]]
        );
        assert_eq!(
            kernel.logins.asked(),
            ["maknae/users/alice/forges/ghe.example_8443"]
        );
        let servers: Vec<_> = state.tokens[0]
            .as_slice()
            .iter()
            .map(|t| t.server())
            .collect();
        assert_eq!(servers, ["ghe.example:8443"]);
        assert!(state.tokens[1].is_empty());
        assert!(state.submitted.is_empty());
    }

    #[tokio::test]
    async fn a_refused_catalog_leaves_each_candidate_not_bound_with_no_forge_list() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("see https://github.com/o/r\n");
        let (end, _) = bounded(open(
            fake.clone(),
            NoLogins::lasting(),
            "hobi",
            Opening {
                wait: false,
                input_cap: 4096,
                workdir: Workdir::of(Ok(None)),
                notes: Box::new(std::io::sink()),
            },
            io.io(),
        ))
        .await;
        assert_eq!(end, End::Left);
        assert_eq!(fake.state.lock().unwrap().submitted, [vec![]]);
        assert!(
            io.output().contains("not bound: github.com: no forge list"),
            "{}",
            io.output()
        );
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn an_unreadable_checkout_says_so_once_without_its_path_and_binds_nothing() {
        use std::os::unix::fs::PermissionsExt;
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let t =
            Scratch(std::env::temp_dir().join(format!("maknae-checkout-{}", std::process::id())));
        let checkout = t.0.join("fixture-checkout-168");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::write(
            checkout.join(".git/config"),
            "[remote \"o\"]\nurl = https://github.com/o/r\n",
        )
        .unwrap();
        std::fs::set_permissions(&checkout, std::fs::Permissions::from_mode(0o777)).unwrap();
        let workdir = Workdir::read(&checkout, nix::unistd::geteuid().as_raw());
        assert_eq!(workdir.cwd.as_deref(), Some(checkout.as_path()));
        assert!(workdir.remotes.is_empty());
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("see o/r\n");
        let notes = Captured::default();
        let (end, _) = bounded(open(
            fake.clone(),
            NoLogins::lasting(),
            "hobi",
            Opening {
                wait: false,
                input_cap: 4096,
                workdir,
                notes: Box::new(notes.clone()),
            },
            io.io(),
        ))
        .await;
        assert_eq!(end, End::Left);
        let said = String::from_utf8(notes.0.lock().unwrap().clone()).unwrap();
        assert_eq!(said, format!("maknae: {CHECKOUT_UNREADABLE}\n"));
        assert!(!said.contains("fixture-checkout-168"));
        assert!(!io.output().contains("fixture-checkout-168"));
        assert!(!io.output().contains(CHECKOUT_UNREADABLE));
    }

    #[test]
    fn outside_a_checkout_nothing_is_said() {
        let outside = Workdir::of(Ok(None));
        assert_eq!(outside.note, None);
        assert!(outside.remotes.is_empty());
    }

    fn agent() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    /// A plain-line session's descriptors: input written, and closed unless the
    /// test keeps writing; output and diagnostics read back.
    struct Pipes {
        lines: Option<Lines>,
        input: Option<OwnedFd>,
        output: OwnedFd,
        diagnostics: OwnedFd,
    }

    fn pipes(input: &str) -> Pipes {
        let mut pipes = open_pipes(input);
        pipes.input = None;
        pipes
    }

    fn open_pipes(input: &str) -> Pipes {
        let (in_r, in_w) = nix::unistd::pipe().unwrap();
        let (out_r, out_w) = nix::unistd::pipe().unwrap();
        let (err_r, err_w) = nix::unistd::pipe().unwrap();
        nix::unistd::write(&in_w, input.as_bytes()).unwrap();
        Pipes {
            lines: Some(Lines::new(in_r, out_w, err_w, 4096).unwrap()),
            input: Some(in_w),
            output: out_r,
            diagnostics: err_r,
        }
    }

    fn drain(fd: &OwnedFd) -> String {
        nix::fcntl::fcntl(
            fd,
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .unwrap();
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n @ 1..) = nix::unistd::read(fd, &mut chunk) {
            out.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(out).unwrap()
    }

    impl Pipes {
        fn io(&mut self) -> Io {
            Io::Plain(self.lines())
        }

        fn lines(&mut self) -> Lines {
            self.lines.take().unwrap()
        }

        fn type_line(&self, line: &str) {
            nix::unistd::write(self.input.as_ref().unwrap(), line.as_bytes()).unwrap();
        }

        fn output(&self) -> String {
            drain(&self.output)
        }

        /// Waits up to [`BOUND`] for `needle` on the output.
        fn shows(&self, needle: &str) -> bool {
            let mut seen = String::new();
            let deadline = std::time::Instant::now() + BOUND;
            loop {
                seen.push_str(&self.output());
                if seen.contains(needle) {
                    return true;
                }
                if std::time::Instant::now() >= deadline {
                    eprintln!("timed out waiting for {needle:?}; saw {seen:?}");
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Waits up to [`BOUND`] for `needle` on the diagnostics.
        fn said(&self, seen: &mut String, needle: &str) -> bool {
            let deadline = std::time::Instant::now() + BOUND;
            loop {
                seen.push_str(&drain(&self.diagnostics));
                if seen.contains(needle) {
                    return true;
                }
                if std::time::Instant::now() >= deadline {
                    eprintln!("timed out waiting for {needle:?}; saw {seen:?}");
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    async fn bounded<F: std::future::Future>(f: F) -> F::Output {
        tokio::time::timeout(BOUND, f)
            .await
            .expect("the session did not end in time")
    }

    /// Runs a session on a thread of its own while the caller holds the one-session
    /// turn: a session registers the ending signals, which other tests send to the
    /// whole process.
    fn spawn_session(
        fake: &Fake,
        logins: NoLogins,
        wait: bool,
        io: impl FnOnce() -> Io + Send + 'static,
    ) -> std::sync::mpsc::Receiver<(End, Left)> {
        spawn_named(fake, logins, "hobi", wait, io)
    }

    fn spawn_named(
        fake: &Fake,
        logins: NoLogins,
        name: &'static str,
        wait: bool,
        io: impl FnOnce() -> Io + Send + 'static,
    ) -> std::sync::mpsc::Receiver<(End, Left)> {
        let session = fake.clone();
        spawn_run(move || open(session, logins, name, quiet(wait), io()))
    }

    fn quiet(wait: bool) -> Opening {
        Opening {
            wait,
            input_cap: 4096,
            workdir: Workdir::of(Ok(None)),
            notes: Box::new(std::io::sink()),
        }
    }

    fn spawn_run<F: std::future::Future<Output = (End, Left)>>(
        run: impl FnOnce() -> F + Send + 'static,
    ) -> std::sync::mpsc::Receiver<(End, Left)> {
        let (tx, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _ = tx.send(rt.block_on(run()));
        });
        done
    }

    fn in_turn(fake: &Fake, logins: NoLogins, wait: bool, lines: Lines) -> (End, Left) {
        let _one = crate::screen::testing::one_session();
        spawn_session(fake, logins, wait, move || Io::Plain(lines))
            .recv_timeout(BOUND)
            .expect("the session did not end in time")
    }

    #[test]
    fn a_name_missing_from_an_incomplete_list_says_try_again() {
        let mut fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 1);
        assert_eq!(
            admit(&fake.roster, "jin"),
            Err("maknae: could not check every agent right now; try again".into())
        );
        assert_eq!(
            admit(&fake.roster, "summarize my files"),
            Err(text::not_an_agent("summarize my files")),
            "a name no agent can have is never 'try again'"
        );
        assert_eq!(
            admit(&fake.roster, "hobi"),
            Ok((agent(), Standing::Enrolled))
        );
        fake.roster.entries.push(AgentEntry {
            agent: "v".into(),
            standing: AgentStanding::Undecided,
            waiting: 0,
            board: false,
        });
        assert_eq!(
            admit(&fake.roster, "v"),
            Err("maknae: the kernel could not decide whether you can task v; try again".into())
        );
        fake.roster.undecided = 0;
        assert_eq!(
            admit(&fake.roster, "jin"),
            Err("maknae: jin is not an agent you can task; see maknae agent list".into())
        );
    }

    #[tokio::test]
    async fn a_name_off_the_list_is_refused_and_never_run_as_a_prompt() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("");
        let ended = bounded(open(
            fake.clone(),
            NoLogins::lasting(),
            "summarize my files",
            Opening {
                wait: false,
                input_cap: 4096,
                workdir: Workdir::of(Ok(None)),
                notes: Box::new(std::io::sink()),
            },
            io.io(),
        ))
        .await;
        assert_eq!(ended, (End::Failed, Left::default()));
        assert_eq!(fake.calls(), ["agents"], "nothing was submitted");
        assert_eq!(io.output(), "");
        for name in ["jin", "list", "help"] {
            assert_eq!(
                admit(&fake.roster, name),
                Err(text::not_an_agent(name)),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_name_past_the_agents_a_session_lists_opens_no_screen() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let names: Vec<String> = (0..=maknae_client::AGENTS_MAX)
            .map(|n| format!("a{n:04}"))
            .collect();
        let entries: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), AgentStanding::Enrolled))
            .collect();
        let fake = Fake::new(&entries, 0);
        for (name, opened) in [
            (&names[maknae_client::AGENTS_MAX - 1], true),
            (names.last().unwrap(), false),
        ] {
            let entered = std::sync::Arc::new(AtomicBool::new(false));
            let seen = entered.clone();
            let enter: Enter = Box::new(move || {
                seen.store(true, Ordering::SeqCst);
                Err(TermError::Ended)
            });
            let (end, _) = bounded(open(
                fake.clone(),
                NoLogins::lasting(),
                name,
                quiet(false),
                Io::Screen(enter, no_settings()),
            ))
            .await;
            assert_eq!(end, End::Failed, "{name}");
            assert_eq!(entered.load(Ordering::SeqCst), opened, "{name}");
        }
        assert_eq!(
            text::past_the_list("a1024"),
            "maknae: a session lists the first 1024 agents and a1024 is not among them; \
             without a terminal, maknae agent a1024 tasks it"
        );
    }

    #[tokio::test]
    async fn an_invalid_banner_refuses_to_open_the_session() {
        let mut fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        fake.roster.banner = Some(BannerSpec {
            text: "SECRET\u{1b}[2J".into(),
            color: None,
        });
        let mut io = pipes("hello\n");
        let (end, _) = bounded(open(
            fake.clone(),
            NoLogins::lasting(),
            "hobi",
            Opening {
                wait: false,
                input_cap: 4096,
                workdir: Workdir::of(Ok(None)),
                notes: Box::new(std::io::sink()),
            },
            io.io(),
        ))
        .await;
        assert_eq!(end, End::Failed);
        assert_eq!(fake.calls(), ["agents"]);
    }

    #[test]
    fn plain_mode_exits_after_acknowledgement_and_wait_waits_for_reports() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("tidy my downloads\n");
        let ended = in_turn(&fake, NoLogins::lasting(), false, io.lines());
        assert_eq!(ended, (End::Left, Left::default()));
        let out = io.output();
        assert!(out.contains("#1 submitted\n"), "{out}");
        assert!(
            !out.contains("tidy my downloads"),
            "the request is not echoed: {out}"
        );
        assert_eq!(fake.calls().iter().filter(|c| **c == "submit").count(), 1);

        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        fake.state.lock().unwrap().report_with = Some("moved 3 files\u{1b}[2J");
        let mut io = pipes("tidy my downloads\n");
        let (end, _) = in_turn(&fake, NoLogins::lasting(), true, io.lines());
        assert_eq!(end, End::Left);
        let out = io.output();
        assert!(
            out.contains("hobi #1\nmoved 3 files\\u{001b}[2J\n"),
            "the report arrives, escaped: {out}"
        );
        let state = fake.state.lock().unwrap();
        assert!(
            state.reports.is_empty(),
            "the report was acknowledged before exit"
        );
        assert_eq!(state.calls.iter().filter(|c| **c == "submit").count(), 1);
    }

    #[test]
    fn the_sessions_login_ends_when_its_vault_token_does() {
        maknae_crypto::init().unwrap();
        let ca = std::env::temp_dir().join(format!("maknae-forge-ca-{}.crt", std::process::id()));
        let issuer =
            maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        std::fs::write(&ca, issuer.pem()).unwrap();
        let api = VaultApi::new("https://127.0.0.1:1", &ca);
        std::fs::remove_file(&ca).unwrap();
        let logins = crate::agent::ForgeLogins {
            api: api.unwrap(),
            token: maknae_vault::user_token(Zeroizing::new("hvs.sentinel".into())).unwrap(),
            expires_at: 4_242,
            place: Err("no place".into()),
        };
        assert_eq!(TokenSupply::login_expires_at(&logins), 4_242);
    }

    #[tokio::test]
    async fn a_collect_naming_a_task_reaches_the_tasker_with_that_task_and_cursor() {
        let kernel = Kernel {
            tasker: Fake::new(&[], 0),
            logins: NoLogins::lasting(),
            hints: no_hints(),
        };
        let cursor = TaskCursor::from_seq(4);
        let task = view(7, TaskState::Reported).task;
        for op in [
            Op::Collect {
                after: Some(cursor.clone()),
                task: Some(task.clone()),
            },
            Op::Collect {
                after: Some(cursor.clone()),
                task: None,
            },
        ] {
            assert!(matches!(
                kernel.perform(&agent(), op, now()).await,
                Ok(Answer::Reports(_))
            ));
        }
        assert_eq!(
            kernel.tasker.state.lock().unwrap().collected,
            [
                ("hobi".to_string(), Some(cursor.clone()), Some(task)),
                ("hobi".to_string(), Some(cursor), None),
            ]
        );
    }

    #[tokio::test]
    async fn an_expired_login_sends_nothing() {
        let now = now();
        let logins = NoLogins::until(now + 7200);
        let kernel = Kernel {
            tasker: Fake::new(&[], 0),
            logins: logins.clone(),
            hints: no_hints(),
        };
        assert!(matches!(
            kernel
                .answer(
                    Ask::Agent(
                        agent(),
                        Op::Collect {
                            after: None,
                            task: None
                        }
                    ),
                    now
                )
                .await,
            Event::Done(Ok(Answer::Reports(_)), _)
        ));
        logins.expire();
        assert!(matches!(
            kernel
                .answer(
                    Ask::Agent(
                        agent(),
                        Op::Collect {
                            after: None,
                            task: None
                        }
                    ),
                    now
                )
                .await,
            Event::LoginExpired
        ));
        for ask in [Ask::Agents, Ask::StopAll] {
            assert!(matches!(kernel.answer(ask, now).await, Event::LoginExpired));
        }
        assert_eq!(
            kernel.tasker.calls(),
            ["collect"],
            "nothing is sent on an expired login"
        );
    }

    #[test]
    fn an_expired_login_ends_a_plain_session_and_says_so() {
        let now = now();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("tidy my downloads\n");
        let (end, _) = in_turn(&fake, NoLogins::until(now), true, io.lines());
        assert_eq!(end, End::Failed);
        let out = io.output();
        assert!(out.contains(crate::agent::LOGIN_EXPIRED), "{out}");
        assert!(!out.contains(text::UNREACHABLE), "{out}");
    }

    /// A pseudo-terminal and the screen its output draws.
    struct OnPty {
        pty: crate::screen::testing::Pty,
        model: crate::screen::testing::Model,
    }

    impl OnPty {
        fn new() -> OnPty {
            OnPty {
                pty: crate::screen::testing::pty(24, 80),
                model: crate::screen::testing::Model::new(24, 80),
            }
        }

        fn type_keys(&self, keys: &[u8]) {
            self.pty.type_keys(keys);
        }

        /// Whether the screen comes to show `text` within the wait.
        fn shows(&mut self, text: &str) -> bool {
            self.model
                .until(&mut self.pty, crate::screen::testing::showing(text))
        }

        fn hang_up(&mut self) {
            self.pty.hang_up();
        }

        /// Whether the last frame taken shows `text`.
        fn showing_now(&self, text: &str) -> bool {
            crate::screen::testing::showing(text)(&self.model.term)
        }
    }

    /// Opens a full-screen session on a pty with `fake`, addressed to hobi.
    fn full_screen(
        fake: &Fake,
        logins: NoLogins,
    ) -> (OnPty, std::sync::mpsc::Receiver<(End, Left)>) {
        screen_named(fake, logins, "hobi")
    }

    fn screen_named(
        fake: &Fake,
        logins: NoLogins,
        name: &'static str,
    ) -> (OnPty, std::sync::mpsc::Receiver<(End, Left)>) {
        let pty = OnPty::new();
        let (input, output) = (pty.pty.slave(), pty.pty.slave());
        let done = spawn_named(fake, logins, name, false, move || {
            Io::Screen(
                Box::new(move || Session::enter_on(input, output)),
                no_settings(),
            )
        });
        (pty, done)
    }

    /// The look of a person with no `ui.yaml`.
    fn no_settings() -> Skin {
        let env = crate::session_screen::testing::env("xterm", None);
        skin(Path::new("/nonexistent/sentinel-913"), None, env)
    }

    /// Opens plain `maknae`'s session on a pty with `fake`.
    fn screen_bare(
        fake: &Fake,
        logins: NoLogins,
    ) -> (OnPty, std::sync::mpsc::Receiver<(End, Left)>) {
        screen_wearing(fake, logins, no_settings())
    }

    fn screen_wearing(
        fake: &Fake,
        logins: NoLogins,
        skin: Skin,
    ) -> (OnPty, std::sync::mpsc::Receiver<(End, Left)>) {
        let pty = OnPty::new();
        let (input, output) = (pty.pty.slave(), pty.pty.slave());
        let session = fake.clone();
        let done = spawn_run(move || {
            let enter: Enter = Box::new(move || Session::enter_on(input, output));
            open_bare(session, logins, quiet(false), enter, skin)
        });
        (pty, done)
    }

    /// Submits `one`, whose report is then read by a collect the fake holds.
    fn submit_one_behind_a_collect(pty: &mut OnPty, fake: &Fake) {
        assert!(pty.shows("connected"), "never connected");
        fake.set(|s| s.report_with = Some("done"));
        fake.hold_collects();
        pty.type_keys(b"one\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        fake.held_collect();
    }

    fn type_one_then_two(pty: &mut OnPty, fake: &Fake) {
        submit_one_behind_a_collect(pty, fake);
        pty.type_keys(b"two\r/x\r");
        assert!(
            pty.shows("unknown command"),
            "the lines after the request were not read"
        );
    }

    fn leave_with_one_unsent(pty: &mut OnPty, done: &std::sync::mpsc::Receiver<(End, Left)>) {
        pty.type_keys(b"/status 1\r/x\r");
        assert!(pty.shows("unknown command"), "the lines were not read");
        pty.type_keys(b"/bye\r");
        assert!(pty.shows("1 request is not yet sent or answered"));
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(pty, done), (End::Left, Left::default()));
    }

    fn ended(pty: &mut OnPty, done: &std::sync::mpsc::Receiver<(End, Left)>) -> (End, Left) {
        let ended = done.recv_timeout(crate::screen::testing::WAIT);
        if ended.is_err() {
            pty.hang_up();
        }
        ended.expect("the session did not end in time")
    }

    #[test]
    fn a_request_queued_behind_a_collect_holds_the_first_bye_and_is_named_on_the_second() {
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        type_one_then_two(&mut pty, &fake);
        pty.type_keys(b"/bye\r");
        assert!(
            pty.shows("1 request is not yet sent or answered"),
            "the first /bye was not held"
        );
        pty.type_keys(b"/bye\r");
        let ended = ended(&mut pty, &done);
        assert_eq!(
            ended,
            (
                End::Failed,
                Left {
                    cut: false,
                    unsent: 1,
                    not_taken: 0,
                }
            )
        );
        assert_eq!(
            ended.1.lines(None),
            ["1 request was not sent; it was not given to an agent"]
        );
        assert_eq!(fake.calls().iter().filter(|c| **c == "submit").count(), 1);
    }

    #[test]
    fn a_request_queued_behind_a_collect_is_named_after_a_signal() {
        use nix::sys::signal::{kill, Signal};
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        type_one_then_two(&mut pty, &fake);
        kill(nix::unistd::Pid::this(), Signal::SIGTERM).unwrap();
        assert_eq!(
            ended(&mut pty, &done),
            (
                End::Signal(Signal::SIGTERM as i32),
                Left {
                    cut: false,
                    unsent: 1,
                    not_taken: 0,
                }
            )
        );
    }

    #[test]
    fn a_request_queued_when_the_login_expires_is_named() {
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let logins = NoLogins::lasting();
        let (mut pty, done) = full_screen(&fake, logins.clone());
        type_one_then_two(&mut pty, &fake);
        logins.expire();
        fake.set(|s| s.hold = false);
        assert!(pty.shows("login expired"), "the login never ended");
        pty.type_keys(b"/bye\r");
        assert_eq!(
            ended(&mut pty, &done),
            (
                End::Failed,
                Left {
                    cut: false,
                    unsent: 1,
                    not_taken: 0,
                }
            )
        );
        assert_eq!(fake.calls().iter().filter(|c| **c == "submit").count(), 1);
    }

    #[test]
    fn a_plain_session_names_a_request_queued_behind_a_collect_after_a_signal() {
        use nix::sys::signal::{kill, Signal};
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = open_pipes("one\n");
        let done = spawn_session(&fake, NoLogins::lasting(), false, {
            let lines = io.lines();
            move || Io::Plain(lines)
        });
        assert!(io.shows("#1 submitted"), "nothing was submitted");
        fake.hold_collects();
        fake.held_collect();
        io.type_line("two\n");
        std::thread::sleep(Duration::from_millis(500));
        kill(nix::unistd::Pid::this(), Signal::SIGTERM).unwrap();
        assert_eq!(
            done.recv_timeout(BOUND).expect("the session did not end"),
            (
                End::Signal(Signal::SIGTERM as i32),
                Left {
                    cut: false,
                    unsent: 1,
                    not_taken: 0,
                }
            )
        );
    }

    #[test]
    fn a_plain_session_names_a_request_queued_when_the_login_expires() {
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let logins = NoLogins::lasting();
        let mut io = open_pipes("one\n");
        let done = spawn_session(&fake, logins.clone(), false, {
            let lines = io.lines();
            move || Io::Plain(lines)
        });
        assert!(io.shows("#1 submitted"), "nothing was submitted");
        fake.hold_collects();
        fake.held_collect();
        io.type_line("two\n");
        std::thread::sleep(Duration::from_millis(500));
        logins.expire();
        fake.set(|s| s.hold = false);
        let deadline = std::time::Instant::now() + BOUND;
        while !io.output().contains(crate::agent::LOGIN_EXPIRED) {
            assert!(
                std::time::Instant::now() < deadline,
                "the login never ended"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        io.input = None;
        assert_eq!(
            done.recv_timeout(BOUND).expect("the session did not end"),
            (
                End::Failed,
                Left {
                    cut: false,
                    unsent: 1,
                    not_taken: 0,
                }
            )
        );
    }

    #[test]
    fn a_plain_session_says_on_stderr_when_the_kernel_is_lost_and_back_and_a_task_is_held() {
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = open_pipes("one\n");
        let done = spawn_session(&fake, NoLogins::lasting(), false, {
            let lines = io.lines();
            move || Io::Plain(lines)
        });
        let mut seen = String::new();
        let deadline = std::time::Instant::now() + BOUND;
        while !fake.calls().contains(&"submit") {
            assert!(
                std::time::Instant::now() < deadline,
                "nothing was submitted"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        fake.set(|s| s.unreachable = true);
        assert!(
            io.said(&mut seen, "maknae: hobi · kernel unreachable, retrying\n"),
            "{seen:?}"
        );
        fake.set(|s| s.unreachable = false);
        assert!(io.said(&mut seen, "maknae: hobi · connected\n"), "{seen:?}");
        fake.set(|s| s.tasks[0].state = TaskState::Held);
        let held = format!("maknae: hobi #1 {}\n", text::held_line());
        assert!(io.said(&mut seen, &held), "{seen:?}");
        io.input = None;
        assert_eq!(
            done.recv_timeout(BOUND).expect("the session did not end").0,
            End::Left
        );
        assert_eq!(seen.matches(&held).count(), 1, "said once: {seen:?}");
        assert_eq!(
            seen.matches("unreachable").count(),
            1,
            "said once: {seen:?}"
        );
    }

    #[test]
    fn the_full_screen_session_tasks_the_agent_and_leaves_on_bye() {
        use crate::screen::testing::{one_session, WAIT};
        let _one = one_session();
        let mut pty = OnPty::new();
        let mut fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        fake.roster.banner = Some(BannerSpec {
            text: "TEST BANNER 630".into(),
            color: None,
        });
        let (input, output) = (pty.pty.slave(), pty.pty.slave());
        let done = spawn_session(&fake, NoLogins::lasting(), false, move || {
            Io::Screen(
                Box::new(move || Session::enter_on(input, output)),
                no_settings(),
            )
        });
        assert!(pty.shows("TEST BANNER 630"), "no banner");
        assert!(pty.shows("connected"), "the header never said connected");
        pty.type_keys(b"tidy my downloads\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        pty.type_keys(b"/bye\r");
        let end = done.recv_timeout(WAIT);
        if end.is_err() {
            pty.hang_up();
        }
        assert_eq!(end, Ok((End::Left, Left::default())));
        assert_eq!(fake.calls().iter().filter(|c| **c == "submit").count(), 1);
    }

    #[test]
    fn facts_name_the_directory_and_what_a_request_would_bind() {
        let hints = Hints {
            forges: Some(vec![github()]),
            remotes: remote_of("https://github.com/example/site.git"),
        };
        let home = Path::new("/home/alex");
        use crate::session_screen::facts;
        let at = |cwd: Option<&str>| facts(cwd.map(Path::new), Some(home), &hints);
        let got = at(Some("/home/alex/src/site"));
        assert_eq!(got.directory, "~/src/site");
        assert_eq!(got.binds, ["example/site"]);
        for (cwd, shown) in [
            (Some("/home/alex"), "~"),
            (Some("/home/alexandra/src"), "/home/alexandra/src"),
            (Some("/srv/site"), "/srv/site"),
            (None, ""),
        ] {
            assert_eq!(at(cwd).directory, shown, "{cwd:?}");
        }
        let unbound = Hints {
            forges: Some(vec![github()]),
            remotes: Remotes(Vec::new()),
        };
        assert!(facts(None, None, &unbound).binds.is_empty());
        let homeless = facts(Some(Path::new("/srv")), None, &hints);
        assert_eq!(homeless.directory, "/srv");
    }

    #[test]
    fn a_status_reply_with_a_count_says_the_line() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        fake.set(|s| s.count = Some(BoardUnseen::Exact(2)));
        let mut io = pipes("tidy my downloads\n/status 1\n");
        let (end, _) = in_turn(&fake, NoLogins::lasting(), false, io.lines());
        assert_eq!(end, End::Left);
        let out = io.output();
        let lines: Vec<&str> = out.lines().collect();
        let status = lines.iter().position(|l| l.starts_with("#1 working"));
        let unseen = lines
            .iter()
            .position(|l| *l == "board: 2 unseen posts; run maknae board --new");
        assert!(status.is_some(), "{out}");
        assert_eq!(unseen, status.map(|at| at + 1), "{out}");
        assert_eq!(out.matches("unseen").count(), 1, "{out}");
    }

    #[test]
    fn wait_ends_once_a_dropped_task_is_closed() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("tidy my downloads\n/drop\n");
        let (end, _) = in_turn(&fake, NoLogins::lasting(), true, io.lines());
        assert_eq!(end, End::Left);
        let out = io.output();
        assert!(out.contains("dropped #1\n"), "{out}");
        assert_eq!(fake.calls().iter().filter(|c| **c == "drop").count(), 1);
    }

    #[test]
    fn stop_all_sends_the_verb_and_says_what_stopped_and_that_a_component_has_not_confirmed() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let mut io = pipes("tidy my downloads\n/stop all\n");
        let (end, _) = in_turn(&fake, NoLogins::lasting(), false, io.lines());
        assert_eq!(end, End::Left);
        let out = io.output();
        assert!(
            out.contains(
                "stopped all of your work: 1 working task stopped, 0 queued tasks dropped, 0 submissions withdrawn\n\
                 some connected components have not yet confirmed the stop; the kernel keeps sending it until they do\n"
            ),
            "{out}"
        );
        assert_eq!(fake.calls().iter().filter(|c| **c == "stop_all").count(), 1);
    }

    #[test]
    fn line_mode_prints_each_entry_once_and_resumes_at_the_oldest_after_a_drop() {
        let mut io = pipes("");
        let mut lines = io.lines();
        let mut conv = Conversation::new(64 * 2, 64);
        let mut printed = None;
        print_new(&mut conv, &Words::new("hobi"), &mut printed, &mut lines).unwrap();
        assert_eq!(printed, None);
        conv.push_note("one").unwrap();
        session::Session::new("hobi", Standing::Enrolled, false).enter(
            Zeroizing::new("mine".into()),
            0,
            &mut conv,
        );
        conv.push_note("two").unwrap();
        print_new(&mut conv, &Words::new("hobi"), &mut printed, &mut lines).unwrap();
        let three = conv.push_note("three").unwrap();
        print_new(&mut conv, &Words::new("hobi"), &mut printed, &mut lines).unwrap();
        print_new(&mut conv, &Words::new("hobi"), &mut printed, &mut lines).unwrap();
        assert_eq!(printed, Some(three));
        conv.push_note(&"a".repeat(60)).unwrap();
        let b = conv.push_note(&"b".repeat(100)).unwrap();
        assert_eq!(
            conv.first(),
            Some(b),
            "the printed entry and the next are gone"
        );
        print_new(&mut conv, &Words::new("hobi"), &mut printed, &mut lines).unwrap();
        drop(lines);
        assert_eq!(
            io.output(),
            format!("one\ntwo\nthree\n{}\n", "b".repeat(100))
        );
        assert_eq!(printed, Some(b));
        assert_eq!(conv.is_seen(b), Some(true));
    }

    #[test]
    fn a_printed_entry_never_grows() {
        let mut conv = Conversation::new(1 << 16, 64);
        let id = conv.push_note(&"report text ✓ ".repeat(20)).unwrap();
        let (entry, at) = entry_text(&conv, &Words::new("hobi"), id);
        assert_eq!(maknae_client::alloc_of(&entry, entry.capacity()), at);
        assert_eq!(entry.as_str(), "report text ✓ ".repeat(20));
    }

    #[test]
    fn a_signal_ends_the_process_with_128_plus_its_number() {
        use crate::screen::run::Exit;
        use crate::session_screen::screen_end;
        assert_eq!(End::Signal(15).exit_code(), ExitCode::from(143));
        assert_eq!(End::Signal(1).exit_code(), ExitCode::from(129));
        assert_eq!(End::Left.exit_code(), ExitCode::SUCCESS);
        assert_eq!(End::Failed.exit_code(), ExitCode::FAILURE);
        assert_eq!(screen_end(Ok(Exit::Signal(2)), false), End::Signal(2));
        assert_eq!(screen_end(Ok(Exit::Bye), false), End::Left);
        assert_eq!(screen_end(Ok(Exit::InputClosed), false), End::Left);
        assert_eq!(screen_end(Ok(Exit::Bye), true), End::Failed);
        assert_eq!(screen_end(Err(TermError::Ended.into()), false), End::Failed);
    }

    #[test]
    fn an_agent_list_that_cannot_be_written_fails() {
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let roster = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0).roster;
        assert_eq!(print_list(&mut Closed, &roster), ExitCode::FAILURE);
        let mut out = Vec::new();
        assert_eq!(print_list(&mut out, &roster), ExitCode::SUCCESS);
        assert_eq!(out, b"hobi\n");
    }

    #[test]
    fn the_stop_all_command_says_what_stopped_and_fails_on_a_refusal_or_an_unknown_outcome() {
        let all = StoppedAllView {
            stopped: 2,
            dropped: 1,
            aborted: 0,
            applied: false,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            print_stopped_all(&mut out, &mut err, Ok(all)),
            ExitCode::SUCCESS
        );
        let lines = text::stopped_all_lines(&all);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n{}\n", lines[0], lines[1])
        );
        assert!(err.is_empty());
        for (failure, said) in [
            (
                TaskerError::Refused {
                    outcome_unknown: true,
                },
                format!("maknae: {}\n", text::STOP_ALL_UNKNOWN),
            ),
            (
                TaskerError::Unreachable {
                    after_write: true,
                    why: "sentinel-881-gone".into(),
                },
                format!("maknae: {}: sentinel-881-gone\n", text::STOP_ALL_UNKNOWN),
            ),
            (
                TaskerError::Protocol("sentinel-881-protocol".into()),
                format!(
                    "maknae: {}: sentinel-881-protocol\n",
                    text::STOP_ALL_UNKNOWN
                ),
            ),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                print_stopped_all(&mut out, &mut err, Err(failure)),
                ExitCode::FAILURE
            );
            assert!(out.is_empty());
            assert_eq!(String::from_utf8(err).unwrap(), said);
        }
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            print_stopped_all(&mut Closed, &mut Vec::new(), Ok(all)),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn a_plain_wait_session_whose_request_was_refused_exits_1() {
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        fake.set(|s| s.refuse_submit = true);
        let mut io = pipes("tidy my downloads\n");
        let ended = in_turn(&fake, NoLogins::lasting(), true, io.lines());
        assert_eq!(
            ended,
            (
                End::Failed,
                Left {
                    cut: false,
                    unsent: 0,
                    not_taken: 1,
                }
            )
        );
        assert_eq!(
            ended.1.lines(Some("hobi")),
            ["1 request was refused, not sent, or of unknown outcome"]
        );
    }

    #[test]
    fn a_plain_wait_session_against_a_contained_agent_exits_1() {
        let fake = Fake::new(&[("hobi", AgentStanding::Contained)], 0);
        let mut io = pipes("tidy my downloads\n");
        let ended = in_turn(&fake, NoLogins::lasting(), true, io.lines());
        assert_eq!(
            ended,
            (
                End::Failed,
                Left {
                    cut: false,
                    unsent: 0,
                    not_taken: 1,
                }
            )
        );
        assert_eq!(
            ended.1.lines(Some("hobi")),
            ["1 request was refused, not sent, or of unknown outcome"]
        );
        assert!(!fake.calls().contains(&"submit"));
        assert_eq!(io.output(), "hobi is on hold because it was contained\n");
    }

    #[test]
    fn a_queued_read_on_leaving_names_nothing_and_exits_0() {
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        submit_one_behind_a_collect(&mut pty, &fake);
        leave_with_one_unsent(&mut pty, &done);
    }

    #[test]
    fn a_submit_typed_after_a_collect_falls_due_is_still_sent() {
        use maknae_client::{COLLECT_IDLE_MS, COLLECT_OPEN_MS};
        let _one = crate::screen::testing::one_session();
        let fake = Fake::new(&[("hobi", AgentStanding::Enrolled)], 0);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("connected"), "never connected");
        std::thread::sleep(Duration::from_millis(COLLECT_IDLE_MS + COLLECT_OPEN_MS));
        fake.set(|s| s.report_with = Some("done"));
        fake.hold_collects();
        pty.type_keys(b"one\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        fake.held_collect();
        leave_with_one_unsent(&mut pty, &done);
    }

    #[test]
    fn what_a_session_left_behind_fails_it_and_is_named() {
        let clean = Left::default();
        assert_eq!(clean.end(End::Left), End::Left);
        assert!(clean.lines(Some("hobi")).is_empty());
        let unsent = Left {
            cut: false,
            unsent: 2,
            not_taken: 0,
        };
        assert_eq!(unsent.end(End::Left), End::Failed);
        assert_eq!(unsent.end(End::Signal(15)), End::Signal(15));
        assert_eq!(
            unsent.lines(Some("hobi")),
            ["2 requests were not sent; they were not given to hobi"]
        );
        let cut = Left {
            cut: true,
            unsent: 0,
            not_taken: 0,
        };
        assert_eq!(cut.end(End::Left), End::Failed);
        assert_eq!(cut.lines(Some("hobi")), [CUT_OFF]);
    }

    #[test]
    fn maknae_agent_names_its_agent_in_the_ending_only_without_a_terminal() {
        let one = Left {
            cut: false,
            unsent: 1,
            not_taken: 0,
        };
        assert_eq!(
            one.lines(ending_agent(true, "hobi")),
            ["1 request was not sent; it was not given to an agent"]
        );
        assert_eq!(
            one.lines(ending_agent(false, "hobi")),
            ["1 request was not sent; it was not given to hobi"]
        );
    }

    #[test]
    fn after_a_screen_session_the_unsent_line_names_no_agent() {
        let one = Left {
            cut: false,
            unsent: 1,
            not_taken: 0,
        };
        assert_eq!(
            one.lines(None),
            ["1 request was not sent; it was not given to an agent"]
        );
        let two = Left { unsent: 2, ..one };
        assert_eq!(
            two.lines(None),
            ["2 requests were not sent; they were not given to an agent"]
        );
        assert_eq!(
            two.lines(Some("hobi")),
            ["2 requests were not sent; they were not given to hobi"]
        );
    }

    fn report_of(agent: &str, seq: u64, text: &str) -> TaskReportView {
        TaskReportView {
            task: TaskRef::from_id(&TaskId([seq as u8; 16])),
            agent: agent.into(),
            close: None,
            text: SecretText::from(Zeroizing::new(text.into())),
            at_secs: 0,
            cursor: TaskCursor::from_seq(REPORTS_FROM + seq),
        }
    }

    type Collect = (String, Option<TaskCursor>, Option<TaskRef>);

    fn collected(fake: &Fake) -> Vec<Collect> {
        fake.state.lock().unwrap().collected.clone()
    }

    /// Waits up to [`BOUND`] for `done`.
    fn eventually(done: impl Fn() -> bool, why: &str) {
        let deadline = std::time::Instant::now() + BOUND;
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{why}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// `rows` rows of report text, numbered from 1, a list so that none joins the next.
    fn tall(rows: usize) -> &'static str {
        let text: String = (1..=rows)
            .map(|n| format!("- row {n:02} of the report\n"))
            .collect();
        Box::leak(text.into_boxed_str())
    }

    fn enrolled(names: &[&'static str]) -> Fake {
        let entries: Vec<_> = names
            .iter()
            .map(|name| (*name, AgentStanding::Enrolled))
            .collect();
        Fake::new(&entries, 0)
    }

    #[test]
    fn a_report_on_a_task_given_here_is_collected_by_name_and_acknowledged_once_seen() {
        use maknae_client::COLLECT_OPEN_MS;
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi", "jin"]);
        fake.set(|s| s.report_with = Some(tall(24)));
        let (mut pty, done) = screen_named(&fake, NoLogins::lasting(), "jin");
        assert!(pty.shows("connected"), "never connected");
        pty.type_keys(b"tidy\r");
        assert!(pty.shows("row 24 of the report"), "the report never came");
        assert!(
            !pty.showing_now("row 01"),
            "the whole report fits the window"
        );
        let task = view(1, TaskState::Reported).task;
        let read: Collect = ("jin".into(), None, Some(task.clone()));
        eventually(|| collected(&fake) == [read.clone()], "no read by name");
        std::thread::sleep(Duration::from_millis(2 * COLLECT_OPEN_MS));
        assert_eq!(
            collected(&fake),
            std::slice::from_ref(&read),
            "acknowledged unseen"
        );
        pty.type_keys(b"\x1b[H");
        assert!(
            pty.shows("row 01 of the report"),
            "Home did not show the top"
        );
        eventually(|| collected(&fake).len() == 2, "never acknowledged");
        let after = Some(TaskCursor::from_seq(REPORTS_FROM + 1));
        let acknowledged: Collect = ("jin".into(), after, Some(task));
        assert_eq!(collected(&fake), [read, acknowledged]);
        assert!(fake.state.lock().unwrap().reports.is_empty());
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Left, Left::default()));
    }

    #[test]
    fn a_report_from_another_session_waits_for_inbox_and_every_acknowledgement_names_a_task() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        fake.set(|s| {
            s.seq = 50;
            s.tasks.push(view(50, TaskState::Reported));
            s.reports
                .push(report_of("hobi", 50, "the report from before"));
        });
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("hobi 1 report"), "the header never named it");
        let lists = || fake.calls().iter().filter(|c| **c == "agents").count();
        eventually(|| lists() >= 3, "the agent list was not read again");
        assert!(collected(&fake).is_empty(), "{:?}", collected(&fake));
        assert!(!pty.showing_now("the report from before"));
        pty.type_keys(b"/inbox\r");
        assert!(pty.shows("the report from before"), "/inbox showed nothing");
        eventually(|| collected(&fake).len() == 2, "never acknowledged");
        let task = view(50, TaskState::Reported).task;
        assert_eq!(
            collected(&fake),
            [
                ("hobi".into(), None, None),
                (
                    "hobi".into(),
                    Some(TaskCursor::from_seq(REPORTS_FROM + 50)),
                    Some(task)
                ),
            ]
        );
        assert!(fake.state.lock().unwrap().reports.is_empty());
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Left, Left::default()));
        let log = collected(&fake);
        assert!(log
            .iter()
            .all(|(_, after, task)| after.is_none() || task.is_some()));
    }

    #[test]
    fn leaving_with_a_report_unread_acknowledges_nothing() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        fake.set(|s| s.report_with = Some(tall(40)));
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("connected"), "never connected");
        pty.type_keys(b"tidy\r");
        assert!(pty.shows("row 40 of the report"), "the report never came");
        eventually(|| collected(&fake).len() == 1, "no read");
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Left, Left::default()));
        let state = fake.state.lock().unwrap();
        assert_eq!(state.reports.len(), 1, "the report left the kernel");
        assert!(state.collected.iter().all(|(_, after, _)| after.is_none()));
    }

    #[test]
    fn at_jin_gives_jin_one_task_while_hobi_stays_addressed() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi", "jin"]);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("connected"), "never connected");
        pty.type_keys(b"@jin x\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        pty.type_keys(b"y\r");
        assert!(pty.shows("#2 submitted"), "no echo");
        assert_eq!(
            fake.state.lock().unwrap().given,
            [("jin".into(), "x".into()), ("hobi".into(), "y".into())]
        );
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Left, Left::default()));
    }

    #[test]
    fn a_slash_opens_the_menu_of_the_sessions_commands() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("connected"), "never connected");
        pty.type_keys(b"/");
        assert!(pty.shows("read the reports that are waiting"), "no menu");
        pty.type_keys(b"bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Left, Left::default()));
    }

    #[test]
    fn an_agent_enrolled_after_the_session_opened_is_named_on_its_requests() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("connected"), "never connected");
        fake.set(|s| {
            s.joined.push(AgentEntry {
                agent: "jin".into(),
                standing: AgentStanding::Enrolled,
                waiting: 0,
                board: false,
            });
        });
        pty.type_keys(b"/agents\r");
        assert!(pty.shows("jin"), "jin never joined the list");
        pty.type_keys(b"@jin sentinel-887-joined\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        assert_eq!(
            fake.state.lock().unwrap().given,
            [("jin".into(), "sentinel-887-joined".into())]
        );
        let rows = pty.model.term.rows();
        let named = rows
            .iter()
            .any(|r| r.contains(" you ") && r.contains("→ jin"));
        assert!(named, "the request does not name jin: {rows:#?}");
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Left, Left::default()));
    }

    #[test]
    fn a_numbered_add_names_the_tasks_agent_in_the_bottom_row_before_enter() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi", "jin"]);
        let (mut pty, done) = full_screen(&fake, NoLogins::lasting());
        assert!(pty.shows("connected"), "never connected");
        pty.type_keys(b"@jin x\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        pty.type_keys(b"/add 1 more");
        let bottom = |pty: &mut OnPty, want: &'static str| {
            pty.model
                .until(&mut pty.pty, move |term| term.row(23).contains(want))
        };
        assert!(
            bottom(&mut pty, "TASK → jin"),
            "{:?}",
            pty.model.term.row(23)
        );
        assert!(!pty.model.term.row(23).contains("hobi"));
        pty.type_keys(b"\r");
        assert!(pty.shows("→ jin #1"), "the add was not headed to jin");
        assert!(
            bottom(&mut pty, "TASK → hobi"),
            "{:?}",
            pty.model.term.row(23)
        );
        let adds = || fake.calls().iter().filter(|c| **c == "add").count();
        eventually(|| adds() == 1, "the add was not sent");
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done).0, End::Left);
    }

    #[test]
    fn plain_maknae_on_a_terminal_opens_with_nobody_addressed_and_sends_no_plain_text() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        let (mut pty, done) = screen_bare(&fake, NoLogins::lasting());
        assert!(pty.shows("nobody addressed"), "the pill names someone");
        assert!(pty.shows("connected"), "never connected");
        pty.type_keys(b"hello\r");
        assert!(pty.shows("not sent: nobody is addressed"), "not refused");
        pty.type_keys(b"/bye\r");
        assert_eq!(
            ended(&mut pty, &done),
            (
                End::Failed,
                Left {
                    cut: false,
                    unsent: 0,
                    not_taken: 1,
                }
            )
        );
        assert!(!fake.calls().contains(&"submit"));
    }

    /// Opens plain `maknae` with `yaml` as the person's `ui.yaml`, until it says
    /// `text`, and gives hobi one request; every byte the terminal was sent.
    fn wearing(yaml: &str, text: &str) -> Vec<u8> {
        let home = crate::session_screen::testing::Home::with_ui(yaml);
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        let (mut pty, done) = screen_wearing(&fake, NoLogins::lasting(), home.skin());
        assert!(pty.shows(text), "never said {text}");
        pty.type_keys(b"@hobi one\r");
        assert!(pty.shows("#1 submitted"), "no echo");
        pty.type_keys(b"/bye\r");
        ended(&mut pty, &done);
        pty.pty.out.seen.clone()
    }

    #[test]
    fn a_session_wears_the_palette_its_person_names() {
        let drawn =
            |bytes: &[u8], ground: &[u8]| bytes.windows(ground.len()).any(|at| at == ground);
        let light = b"48;2;251;250;255";
        let dark = b"48;2;19;17;28";
        let worn = wearing("theme: light\n", "connected");
        assert!(drawn(&worn, light) && !drawn(&worn, dark));
        let worn = wearing("theme: dark\n", "connected");
        assert!(drawn(&worn, dark) && !drawn(&worn, light));
    }

    /// Opens plain `maknae` on a terminal `env` describes, enters each of
    /// `lines` until the screen says its text, and leaves; every byte it was sent.
    fn entered(env: Env, yaml: &str, lines: &[(&str, &str)]) -> Vec<u8> {
        let home = crate::session_screen::testing::Home::with_ui(yaml);
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        let (mut pty, done) = screen_wearing(&fake, NoLogins::lasting(), home.skin_on(env));
        assert!(pty.shows("connected"), "never connected");
        for (line, text) in lines {
            pty.type_keys(format!("{line}\r").as_bytes());
            assert!(
                pty.shows(text),
                "{line} never said {text}: {:#?}",
                pty.model.term.rows()
            );
        }
        pty.type_keys(b"/bye\r");
        ended(&mut pty, &done);
        assert!(pty.pty.out.wait_for(crate::screen::term::LEAVE));
        pty.pty.out.seen.clone()
    }

    fn at(bytes: &[u8], what: &[u8]) -> Option<usize> {
        bytes.windows(what.len()).position(|at| at == what)
    }

    #[test]
    fn theme_changes_the_palette_while_the_session_runs() {
        let env = crate::session_screen::testing::env("xterm", None);
        let sent = entered(
            env,
            "",
            &[
                ("/theme", "Palettes"),
                ("/theme light", "using the light palette"),
            ],
        );
        let dark = at(&sent, b"48;2;19;17;28").expect("never dark");
        let light = at(&sent, b"48;2;251;250;255").expect("never light");
        assert!(dark < light);
        assert_eq!(at(&sent[light..], b"48;2;19;17;28"), None, "dark came back");
        assert_eq!(at(&sent, b"\x1b]"), None, "a palette was loaded");
    }

    #[test]
    fn no_color_draws_none_until_a_palette_is_named() {
        let env = crate::session_screen::testing::env("xterm", Some("1"));
        let sent = entered(env, "", &[("@hobi one", "#1 submitted")]);
        let coloured = |bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let sgr = text.split("\x1b[").filter_map(|s| s.split_once('m'));
            let codes =
                sgr.filter(|(codes, _)| codes.bytes().all(|b| b.is_ascii_digit() || b == b';'));
            let codes: Vec<u16> = codes
                .flat_map(|(codes, _)| {
                    codes
                        .split(';')
                        .map(|c| c.parse().unwrap_or(0))
                        .collect::<Vec<_>>()
                })
                .collect();
            codes.iter().any(|code| *code >= 30)
        };
        assert!(!coloured(&sent), "a colour was sent");
        let sent = entered(env, "", &[("/theme light", "using the light palette")]);
        assert!(coloured(&sent));
    }

    #[test]
    fn a_console_is_loaded_with_the_palette_before_it_is_drawn_and_reset_at_the_end() {
        let env = crate::session_screen::testing::env("linux", None);
        let sent = entered(env, "", &[("/theme light", "using the light palette")]);
        let dark = at(&sent, b"\x1b]P013111c").expect("dark was never loaded");
        let light = at(&sent, b"\x1b]P0fbfaff").expect("light was never loaded");
        let frame = at(&sent, b"\x1b[?2026h").unwrap();
        assert!(dark < frame && frame < light);
        assert_eq!(at(&sent, b"48;"), None, "a colour beyond the 16 was sent");
        let reset = at(&sent, b"\x1b]R").expect("the colours were left loaded");
        assert!(reset > light);
        let own = entered(env, "theme: system\n", &[]);
        assert_eq!(
            at(&own, b"\x1b]"),
            None,
            "system changed the console's colours"
        );
    }

    #[test]
    fn a_settings_file_that_cannot_be_used_is_said_and_the_session_works() {
        wearing("theme: sentinel-913\n", "no palette is named sentinel-913");
        wearing("policy: {}\n", "unknown key 'policy'");
    }

    #[test]
    fn an_expired_login_ends_the_session_screen_and_says_so() {
        let _one = crate::screen::testing::one_session();
        let fake = enrolled(&["hobi"]);
        let logins = NoLogins::lasting();
        let (mut pty, done) = full_screen(&fake, logins.clone());
        assert!(pty.shows("connected"), "never connected");
        logins.expire();
        pty.type_keys(b"/agents\r");
        assert!(pty.shows("login expired"), "the header never said so");
        assert!(pty.shows("your Vault login expired"), "never said");
        pty.type_keys(b"/bye\r");
        assert_eq!(ended(&mut pty, &done), (End::Failed, Left::default()));
    }

    #[tokio::test]
    async fn a_clock_before_1970_sends_nothing_and_the_header_says_so() {
        let fake = enrolled(&["hobi"]);
        let kernel = Kernel {
            tasker: fake.clone(),
            logins: NoLogins::lasting(),
            hints: no_hints(),
        };
        let mut desk = Desk::new(&fake.roster.entries, 0, Some("hobi"));
        let mut conv = Conversation::for_prompt_ceiling(maknae_config::PROMPT_MAX_CEILING);
        desk.enter(Zeroizing::new("tidy my downloads".into()), 0, &mut conv);
        let Some(maknae_client::Call::Agent(_, op)) = desk.next_op(0, &conv) else {
            panic!("no request to send");
        };
        let (ask_tx, ask_rx) = mpsc::unbounded_channel();
        let (event_tx, mut event_rx) = mpsc::channel(4);
        ask_tx.send(Ask::Agent(agent(), op)).unwrap();
        drop(ask_tx);
        kernel.relay(ask_rx, event_tx, || None, |ask| ask).await;
        let Some(Event::Done(answer, None)) = event_rx.recv().await else {
            panic!("no answer");
        };
        assert!(matches!(answer, Err(Failure::Clock)), "{answer:?}");
        desk.done(answer, 0, &mut conv);
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        let header = crate::tasking::desk::summary(&desk);
        assert_eq!(header.state, crate::screen::HeaderState::Clock);
        assert_eq!(text::header_state(header.state), text::CLOCK);
        assert_eq!(desk.not_taken(), 1);
    }
}
