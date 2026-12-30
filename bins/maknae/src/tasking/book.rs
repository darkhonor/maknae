use super::commands::{parse, Parsed};
use super::text::{self, Unknown};
use crate::screen::store::{Conversation, EntryId, EntryKind};
use crate::screen::HeaderLine;
use maknae_client::Unbound;
use maknae_proto::{
    AgentStanding, Binding, SecretText, TaskCursor, TaskPage, TaskRef, TaskReportPage,
    TaskReportView, TaskState, TaskView,
};
use std::collections::{BTreeSet, VecDeque};
use zeroize::Zeroizing;

pub const POLL_EVERY_MS: u64 = 1_000;
pub const COLLECT_OPEN_MS: u64 = 2_000;
pub const COLLECT_IDLE_MS: u64 = 5_000;
/// The most `TaskList` pages one poll follows before the next poll starts over.
pub const SWEEP_PAGES: u32 = 16;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
pub(crate) const SPIN_MS: u64 = 100;
/// Notices kept while the conversation has no room for them.
pub const UNSAID_CAP: usize = 8;

/// The caller's standing with the agent, as the agent list said when the session opened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Standing {
    Enrolled,
    Contained,
    Withdrawn,
    Removed,
}

impl Standing {
    /// `None` for an undecided entry, which opens no session.
    pub fn of(standing: AgentStanding) -> Option<Standing> {
        match standing {
            AgentStanding::Enrolled => Some(Standing::Enrolled),
            AgentStanding::Contained => Some(Standing::Contained),
            AgentStanding::Withdrawn => Some(Standing::Withdrawn),
            AgentStanding::Removed => Some(Standing::Removed),
            AgentStanding::Undecided => None,
        }
    }
}

/// One tasker verb for the caller's client to send.
#[derive(Debug)]
pub enum Op {
    Collect {
        after: Option<TaskCursor>,
    },
    /// One `TaskList` page.
    Poll {
        after: Option<TaskCursor>,
    },
    /// Every `TaskList` page.
    ListAll,
    Submit {
        text: SecretText,
    },
    /// `bound` is what the task was last seen bound to.
    Add {
        task: TaskRef,
        text: SecretText,
        bound: Vec<Binding>,
    },
    Stop {
        task: TaskRef,
    },
    Drop {
        task: TaskRef,
    },
    Status {
        task: TaskRef,
    },
    /// All of the person's own work, with every agent.
    StopAll,
}

#[derive(Debug)]
pub enum Answer {
    Reports(TaskReportPage),
    Page(TaskPage),
    Tasks(Vec<TaskView>),
    View(TaskView),
    /// The kernel's view of a submitted task, and the candidates the client did not bind.
    Submitted(TaskView, Vec<Unbound>),
    /// The kernel's view of a task its add bound, and the candidates the client did not bind.
    Added(TaskView, Vec<Unbound>),
    StoppedAll(maknae_proto::StoppedAllView),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Failure {
    Refused {
        outcome_unknown: bool,
    },
    Unreachable {
        after_write: bool,
    },
    Protocol(String),
    /// No plane leaf could be had, so nothing was sent.
    NoIdentity,
    Clock,
    /// The client refused before sending, for this reason.
    NotSent(String),
}

impl Failure {
    /// Whether the verb may have taken effect although no answer says so.
    fn unknown(&self) -> bool {
        match self {
            Failure::Refused { outcome_unknown } => *outcome_unknown,
            Failure::Unreachable { after_write } => *after_write,
            Failure::Protocol(_) => true,
            Failure::NoIdentity | Failure::Clock | Failure::NotSent(_) => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entered {
    Stay,
    Leave,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Connection {
    Connecting,
    Connected,
    Unreachable,
    Unreadable,
    NoIdentity,
    Clock,
}

/// What the verb in flight was, to read its answer.
#[derive(Debug)]
enum Asked {
    Collect { after: Option<u64>, away: bool },
    Poll { from: Option<u64>, pages: u32 },
    ListAll { opening: bool },
    Submit,
    Add(u32),
    Stop(u32),
    Drop(u32),
    StopAll,
    Status(u32),
}

impl Asked {
    /// Something the person typed, not a read the session makes on its own.
    fn typed(&self) -> bool {
        !matches!(
            self,
            Asked::Collect { .. } | Asked::Poll { .. } | Asked::ListAll { opening: true }
        )
    }

    /// A submit, add, stop, drop or stop of all work: what is handed to the agents.
    fn steering(&self) -> bool {
        matches!(
            self,
            Asked::Submit | Asked::Add(_) | Asked::Stop(_) | Asked::Drop(_) | Asked::StopAll
        )
    }
}

struct Task {
    number: u32,
    task: TaskRef,
    view: Option<TaskView>,
    polled_at: u64,
    /// Its report or close notice is in the conversation.
    placed: bool,
    /// A finished poll no longer returns it.
    gone: bool,
    /// Submitted in this session.
    mine: bool,
}

impl Task {
    fn state(&self) -> Option<TaskState> {
        self.view.as_ref().map(|v| v.state)
    }

    /// Shown with an indicator.
    fn shown(&self) -> bool {
        !self.placed
            && !self.gone
            && matches!(
                self.state(),
                Some(
                    TaskState::Queued | TaskState::Working | TaskState::Held | TaskState::Reported
                )
            )
    }

    /// What a command with no number may act on.
    fn open(&self) -> bool {
        !self.gone
            && matches!(
                self.state(),
                Some(TaskState::Queued | TaskState::Working | TaskState::Held)
            )
    }

    fn cursor(&self) -> Option<u64> {
        self.view.as_ref().map(|v| v.cursor.seq())
    }
}

/// A collected report not yet in the conversation.
struct Held {
    report: TaskReportView,
    away: bool,
}

/// The session's tasks and the verbs that keep them current: numbering, the
/// poll and collect plan, the acknowledgement cursor, and what the person is
/// told. Sends nothing itself: the caller takes each [`Op`] from
/// [`Book::next_op`] and hands its answer to [`Book::done`].
pub struct Book {
    agent: String,
    standing: Standing,
    announce: bool,
    tasks: Vec<Task>,
    queue: VecDeque<(Op, Asked)>,
    flight: Option<Asked>,
    connection: Connection,
    reread: bool,
    sweep: Option<(TaskCursor, Option<u64>, u32)>,
    swept: BTreeSet<TaskRef>,
    next_poll: u64,
    collected_at: u64,
    collect_soon: bool,
    acked: Option<u64>,
    placed: VecDeque<(u64, EntryId)>,
    high: Option<u64>,
    held: VecDeque<Held>,
    collect_refusal_said: bool,
    stopped: bool,
    status: Vec<String>,
    away: bool,
    adopt: bool,
    unsaid: VecDeque<String>,
    folded: bool,
    warned: bool,
    lost: usize,
    not_taken: usize,
    plain: bool,
}

impl std::fmt::Debug for Book {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Book")
            .field("tasks", &self.tasks.len())
            .field("queued", &self.queue.len())
            .field("held", &self.held.len())
            .finish()
    }
}

impl Book {
    /// `announce` prints each task's state changes as lines, for a session
    /// without a screen.
    pub fn new(agent: &str, standing: Standing, announce: bool) -> Book {
        let mut queue = VecDeque::new();
        queue.push_back((
            Op::Collect { after: None },
            Asked::Collect {
                after: None,
                away: true,
            },
        ));
        queue.push_back((Op::ListAll, Asked::ListAll { opening: true }));
        Book {
            agent: text::safe(agent),
            standing,
            announce,
            tasks: Vec::new(),
            queue,
            flight: None,
            connection: Connection::Connecting,
            reread: false,
            sweep: None,
            swept: BTreeSet::new(),
            next_poll: 0,
            collected_at: 0,
            collect_soon: false,
            acked: None,
            placed: VecDeque::new(),
            high: None,
            held: VecDeque::new(),
            collect_refusal_said: false,
            stopped: false,
            status: Vec::new(),
            away: true,
            adopt: false,
            unsaid: VecDeque::with_capacity(UNSAID_CAP + 1),
            folded: false,
            warned: false,
            lost: 0,
            not_taken: 0,
            plain: announce,
        }
    }

    /// The agent's name, made safe to display.
    pub fn agent(&self) -> &str {
        &self.agent
    }

    pub fn status(&self) -> &[String] {
        &self.status
    }

    pub fn header(&self) -> HeaderLine {
        let state = match (self.stopped, self.connection, self.standing) {
            (true, _, _) => text::LOGIN_ENDED,
            (_, Connection::Unreachable, _) => text::UNREACHABLE,
            (_, Connection::Unreadable, _) => text::UNREADABLE,
            (_, Connection::NoIdentity, _) => text::NO_IDENTITY,
            (_, Connection::Clock, _) => text::CLOCK,
            (_, _, Standing::Removed) => "removed",
            (_, _, Standing::Contained) => "on hold (contained)",
            (_, _, Standing::Withdrawn) => "you can no longer task this agent",
            (_, Connection::Connecting, Standing::Enrolled) => text::CONNECTING,
            (_, Connection::Connected, Standing::Enrolled) => text::CONNECTED,
        };
        let right = match self.held.len() {
            0 if !self.unsaid.is_empty() => "a notice is waiting: scroll down to read on".into(),
            0 => String::new(),
            1 => "1 report waiting: scroll down to read on".into(),
            n => format!("{n} reports waiting: scroll down to read on"),
        };
        HeaderLine {
            left: format!("{} · {state}", self.agent),
            right,
        }
    }

    /// Whether an indicator is on screen, so the spinner turns.
    pub fn animating(&self) -> bool {
        !self.stopped && self.tasks.iter().any(Task::shown)
    }

    /// Whether the session polls no more (its login ended).
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "#885: public once in maknae-client")
    )]
    pub fn in_flight(&self) -> bool {
        self.flight.is_some()
    }

    /// Whether anything typed or the opening reads are still queued or unanswered.
    pub fn busy(&self) -> bool {
        self.unanswered() > 0
            || !self.queue.is_empty()
            || matches!(self.flight, Some(Asked::ListAll { opening: true }))
    }

    /// Operations queued and not yet handed out.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "#885: public once in maknae-client")
    )]
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    fn count_queued(&self, of: fn(&Asked) -> bool) -> usize {
        self.queue.iter().filter(|(_, asked)| of(asked)).count()
    }

    /// Steering requests that were never sent: still queued, or dropped when the
    /// login ended.
    pub fn unsent(&self) -> usize {
        self.lost + self.count_queued(Asked::steering)
    }

    /// Steering requests refused here, or answered as not sent, refused, or of unknown outcome.
    pub fn not_taken(&self) -> usize {
        self.not_taken
    }

    /// Requests and reads the person typed that are queued, or sent and not yet answered.
    pub fn unanswered(&self) -> usize {
        self.count_queued(Asked::typed)
            + usize::from(self.flight.as_ref().is_some_and(Asked::typed))
    }

    /// The person asked to leave. While requests are unanswered the first ask is
    /// refused with a notice and the next one leaves.
    pub fn leave(&mut self, conv: &mut Conversation) -> Entered {
        let n = self.unanswered();
        if n == 0 || self.warned {
            return Entered::Leave;
        }
        self.warned = true;
        self.say(conv, &text::not_answered_yet(n));
        Entered::Stay
    }

    /// The connection as the header names it.
    pub fn link(&self) -> &'static str {
        match self.connection {
            Connection::Connecting => text::CONNECTING,
            Connection::Connected => text::CONNECTED,
            Connection::Unreachable => text::UNREACHABLE,
            Connection::Unreadable => text::UNREADABLE,
            Connection::NoIdentity => text::NO_IDENTITY,
            Connection::Clock => text::CLOCK,
        }
    }

    /// The numbers of the shown tasks that are on hold.
    pub fn held(&self) -> Vec<u32> {
        self.tasks
            .iter()
            .filter(|t| t.shown() && t.state() == Some(TaskState::Held))
            .map(|t| t.number)
            .collect()
    }

    /// Whether a submit, add, stop or drop is sent and unanswered.
    pub fn steering_in_flight(&self) -> bool {
        matches!(
            self.flight,
            Some(Asked::Submit | Asked::Add(_) | Asked::Stop(_) | Asked::Drop(_) | Asked::StopAll)
        )
    }

    /// An entered line: a request, a command, or nothing.
    pub fn enter(&mut self, line: Zeroizing<String>, now: u64, conv: &mut Conversation) -> Entered {
        let parsed = parse(&line);
        if parsed != Parsed::Bye {
            self.warned = false;
        }
        if self.stopped && !matches!(parsed, Parsed::Empty | Parsed::Bye | Parsed::Help) {
            if matches!(
                parsed,
                Parsed::Request
                    | Parsed::Add { .. }
                    | Parsed::Stop(_)
                    | Parsed::StopAll
                    | Parsed::Drop(_)
            ) {
                self.not_taken += 1;
            }
            self.say(conv, text::LOGIN_STOPPED);
            return Entered::Stay;
        }
        let entered = match parsed {
            Parsed::Empty => Entered::Stay,
            Parsed::Request => {
                if let Some(refusal) = self.refuse_tasking() {
                    self.refuse(conv, &refusal);
                } else if conv.push(EntryKind::Request, &line).is_err() {
                    self.refuse(conv, text::CONVERSATION_FULL);
                } else {
                    let text = SecretText::from(line);
                    self.queue.push_back((Op::Submit { text }, Asked::Submit));
                    return self.after_entry(now);
                }
                Entered::Stay
            }
            Parsed::Add { number, text } => {
                self.add(number, text, &line, conv);
                Entered::Stay
            }
            Parsed::Stop(number) => {
                self.steer(number, conv, true);
                Entered::Stay
            }
            Parsed::Drop(number) => {
                self.steer(number, conv, false);
                Entered::Stay
            }
            Parsed::StopAll => {
                self.queue.push_back((Op::StopAll, Asked::StopAll));
                Entered::Stay
            }
            Parsed::Status(Some(n)) => {
                match self.task_index(n) {
                    Some(at) => {
                        let task = self.tasks[at].task.clone();
                        self.queue
                            .push_back((Op::Status { task }, Asked::Status(n)));
                    }
                    None => self.say(conv, &format!("there is no task #{n}")),
                }
                Entered::Stay
            }
            Parsed::Status(None) => {
                let lines: Vec<String> = self
                    .tasks
                    .iter()
                    .filter(|t| t.shown())
                    .map(|t| self.status_of(t, now))
                    .collect();
                if lines.is_empty() {
                    self.say(conv, "no open tasks");
                }
                for line in lines {
                    self.say(conv, &line);
                }
                Entered::Stay
            }
            Parsed::List => {
                self.queue
                    .push_back((Op::ListAll, Asked::ListAll { opening: false }));
                Entered::Stay
            }
            Parsed::Bye => self.leave(conv),
            Parsed::Help => {
                for line in text::help_lines() {
                    self.say(conv, &line);
                }
                Entered::Stay
            }
            Parsed::Unknown => {
                self.say(conv, text::UNKNOWN_COMMAND);
                Entered::Stay
            }
            Parsed::Usage(usage) => {
                self.say(conv, usage);
                Entered::Stay
            }
        };
        self.refresh(now);
        entered
    }

    fn after_entry(&mut self, now: u64) -> Entered {
        self.refresh(now);
        Entered::Stay
    }

    fn refuse_tasking(&self) -> Option<String> {
        match self.standing {
            Standing::Enrolled => None,
            Standing::Withdrawn => Some(format!("you can no longer task {}", self.agent)),
            Standing::Removed | Standing::Contained => self.refuse_steering(),
        }
    }

    fn refuse_steering(&self) -> Option<String> {
        match self.standing {
            Standing::Enrolled | Standing::Withdrawn => None,
            Standing::Removed => Some(format!("{} was removed", self.agent)),
            Standing::Contained => Some(format!(
                "{} is on hold because it was contained",
                self.agent
            )),
        }
    }

    fn add(&mut self, number: Option<u32>, add: &str, line: &str, conv: &mut Conversation) {
        if let Some(refusal) = self.refuse_tasking() {
            return self.refuse(conv, &refusal);
        }
        let Some((n, task)) = self.target(number, conv, "add to") else {
            return;
        };
        if conv.push(EntryKind::Request, line).is_err() {
            return self.refuse(conv, text::CONVERSATION_FULL);
        }
        let (copy, _) = add_copy(add);
        let bound = self
            .index_of(&task)
            .and_then(|at| self.tasks[at].view.as_ref())
            .map(|v| v.bindings.clone())
            .unwrap_or_default();
        self.queue.push_back((
            Op::Add {
                task,
                text: SecretText::from(copy),
                bound,
            },
            Asked::Add(n),
        ));
    }

    fn steer(&mut self, number: Option<u32>, conv: &mut Conversation, stop: bool) {
        if let Some(refusal) = self.refuse_steering() {
            return self.refuse(conv, &refusal);
        }
        let verb = if stop { "stop" } else { "drop" };
        let Some((n, task)) = self.target(number, conv, verb) else {
            return;
        };
        let op = if stop {
            (Op::Stop { task }, Asked::Stop(n))
        } else {
            (Op::Drop { task }, Asked::Drop(n))
        };
        self.queue.push_back(op);
    }

    /// Task `number`, or with none the newest open task.
    fn target(
        &mut self,
        number: Option<u32>,
        conv: &mut Conversation,
        verb: &str,
    ) -> Option<(u32, TaskRef)> {
        let found = match number {
            Some(n) => self.task_index(n).map(|at| &self.tasks[at]),
            None => self
                .tasks
                .iter()
                .filter(|t| t.open())
                .max_by_key(|t| t.cursor()),
        }
        .map(|t| (t.number, t.task.clone()));
        match (found, number) {
            (Some(found), _) => Some(found),
            (None, Some(n)) => {
                self.refuse(conv, &format!("there is no task #{n}"));
                None
            }
            (None, None) => {
                self.refuse(conv, &format!("there is no open task to {verb}"));
                None
            }
        }
    }

    fn refuse(&mut self, conv: &mut Conversation, why: &str) {
        self.not_taken += 1;
        self.say(conv, why);
    }

    fn task_index(&self, n: u32) -> Option<usize> {
        let at = usize::try_from(n).ok()?.checked_sub(1)?;
        (at < self.tasks.len()).then_some(at)
    }

    /// The next verb to send, or `None` while one is in flight or none is due.
    pub fn next_op(&mut self, now: u64, conv: &Conversation) -> Option<Op> {
        if self.flight.is_some() || self.stopped {
            return None;
        }
        if let Some((op, asked)) = self.queue.pop_front() {
            self.flight = Some(asked);
            return Some(op);
        }
        if let Some((after, from, pages)) = self.sweep.take() {
            self.flight = Some(Asked::Poll { from, pages });
            return Some(Op::Poll { after: Some(after) });
        }
        let shown = self.tasks.iter().any(Task::shown);
        let every = if shown {
            COLLECT_OPEN_MS
        } else {
            COLLECT_IDLE_MS
        };
        if self.held.is_empty() && (self.collect_soon || now >= self.collected_at + every) {
            self.collect_soon = false;
            let after = self.ack_upto(conv).filter(|upto| Some(*upto) != self.acked);
            self.flight = Some(Asked::Collect {
                after,
                away: self.away,
            });
            return Some(Op::Collect {
                after: after.map(TaskCursor::from_seq),
            });
        }
        if (self.reread || shown) && now >= self.next_poll {
            self.reread = false;
            let from = self.poll_from();
            self.swept.clear();
            self.flight = Some(Asked::Poll { from, pages: 1 });
            return Some(Op::Poll {
                after: from.map(TaskCursor::from_seq),
            });
        }
        None
    }

    /// The submission ordinal a poll lists after: just before the oldest shown
    /// task, or with none shown after the newest known one, so a task a lost
    /// answer may have created is still found.
    fn poll_from(&self) -> Option<u64> {
        match self
            .tasks
            .iter()
            .filter(|t| t.shown())
            .filter_map(Task::cursor)
            .min()
        {
            Some(oldest) => oldest.checked_sub(1),
            None => self.tasks.iter().filter_map(Task::cursor).max(),
        }
    }

    /// The newest report cursor every report up to which has been on screen.
    fn ack_upto(&self, conv: &Conversation) -> Option<u64> {
        let mut upto = self.acked;
        for (cursor, id) in &self.placed {
            if conv.is_seen(*id) == Some(false) {
                break;
            }
            upto = Some(*cursor);
        }
        upto
    }

    /// The answer to the verb [`Book::next_op`] last gave.
    pub fn done(&mut self, answer: Result<Answer, Failure>, now: u64, conv: &mut Conversation) {
        let Some(asked) = self.flight.take() else {
            return;
        };
        match asked {
            Asked::Collect { .. } => self.collected_at = now,
            Asked::Poll { .. } => self.next_poll = now + POLL_EVERY_MS,
            _ => {}
        }
        match &answer {
            Ok(_) | Err(Failure::Refused { .. }) => self.connection = Connection::Connected,
            Err(Failure::Unreachable { .. }) => self.connection = Connection::Unreachable,
            Err(Failure::Protocol(_)) => self.connection = Connection::Unreadable,
            Err(Failure::NoIdentity) => self.connection = Connection::NoIdentity,
            Err(Failure::Clock) => self.connection = Connection::Clock,
            Err(Failure::NotSent(_)) => {}
        }
        match (asked, answer) {
            (Asked::Collect { after, away }, Ok(Answer::Reports(page))) => {
                self.collected(after, away, page, now, conv)
            }
            (Asked::Collect { .. }, Err(e)) => self.collect_failed(&e, conv),
            (Asked::Poll { from, pages }, Ok(Answer::Page(page))) => {
                self.polled(from, pages, page, now, conv)
            }
            (Asked::Poll { .. }, Err(_)) => {
                self.sweep = None;
                self.reread = true;
            }
            (Asked::ListAll { opening }, Ok(Answer::Tasks(all))) => {
                self.listed(opening, all, now, conv)
            }
            (Asked::ListAll { opening: false } | Asked::Status(_), Err(e)) => {
                self.say(conv, &read_failure(&e))
            }
            (Asked::ListAll { opening: true }, Err(_)) => self.reread = true,
            (Asked::Submit, Ok(Answer::Submitted(view, unbound))) => {
                self.submitted(view, &unbound, now, conv)
            }
            (Asked::Add(n), Ok(Answer::View(view))) => {
                self.update(view, now, conv);
                self.say(conv, &format!("added to #{n}"));
            }
            (Asked::Add(n), Ok(Answer::Added(view, unbound))) => {
                let echo = text::echo_lines(&view.bindings, &view.reach, &unbound);
                self.update(view, now, conv);
                self.say(conv, &format!("added to #{n}"));
                for line in &echo {
                    self.say(conv, line);
                }
            }
            (Asked::Stop(n), Ok(Answer::View(view))) => {
                self.update(view, now, conv);
                self.say(conv, &format!("stopped #{n}"));
            }
            (Asked::Drop(n), Ok(Answer::View(view))) => {
                let task = view.task.clone();
                self.update(view, now, conv);
                if let Some(at) = self.index_of(&task) {
                    self.tasks[at].gone = true;
                }
                self.say(conv, &format!("dropped #{n}"));
            }
            (Asked::StopAll, Ok(Answer::StoppedAll(all))) => {
                for line in text::stopped_all_lines(&all) {
                    self.say(conv, &line);
                }
                self.reread = true;
            }
            (Asked::Status(n), Ok(Answer::View(view))) => {
                self.update(view, now, conv);
                if let Some(at) = self.task_index(n) {
                    let line = self.full_status(&self.tasks[at], now);
                    self.say(conv, &line);
                }
            }
            (Asked::Submit, Err(e)) => self.steer_failed(Unknown::Submit, &e, conv),
            (Asked::Add(n), Err(e)) => self.steer_failed(Unknown::Add(n), &e, conv),
            (Asked::Stop(n), Err(e)) => self.steer_failed(Unknown::Stop(n), &e, conv),
            (Asked::Drop(n), Err(e)) => self.steer_failed(Unknown::Drop(n), &e, conv),
            (Asked::StopAll, Err(e)) => self.steer_failed(Unknown::StopAll, &e, conv),
            (_, Ok(_)) => {
                self.connection = Connection::Unreadable;
                self.say(
                    conv,
                    "the kernel answered with something other than what was asked",
                );
                self.reread = true;
            }
        }
        self.refresh(now);
    }

    pub fn unseen(&mut self, unseen: maknae_proto::BoardUnseen, conv: &mut Conversation) {
        if let Some(line) = text::board_unseen_line(unseen) {
            self.say(conv, &line);
        }
    }

    fn steer_failed(&mut self, op: Unknown, e: &Failure, conv: &mut Conversation) {
        self.not_taken += 1;
        if e.unknown() {
            self.say(conv, &text::outcome_unknown_line(op));
            self.reread = true;
            self.adopt |= op == Unknown::Submit;
            return;
        }
        let line = match (op, e) {
            (Unknown::Submit, Failure::Clock) => {
                "the system clock reads before 1970; your request was not sent".to_string()
            }
            (_, Failure::Clock) => {
                "the system clock reads before 1970; nothing was sent".to_string()
            }
            (Unknown::Submit, Failure::NoIdentity) => {
                "no plane identity could be had; your request was not sent".to_string()
            }
            (_, Failure::NoIdentity) => {
                "no plane identity could be had; nothing was sent".to_string()
            }
            (Unknown::Submit, Failure::Unreachable { .. }) => {
                "the kernel could not be reached; your request was not sent".to_string()
            }
            (_, Failure::Unreachable { .. }) => {
                "the kernel could not be reached; nothing was sent".to_string()
            }
            (Unknown::Submit, Failure::NotSent(why)) => {
                format!("{why}; your request was not sent")
            }
            (_, Failure::NotSent(why)) => format!("{why}; nothing was sent"),
            _ => "the kernel refused it".to_string(),
        };
        self.say(conv, &line);
    }

    fn collected(
        &mut self,
        after: Option<u64>,
        away: bool,
        page: TaskReportPage,
        now: u64,
        conv: &mut Conversation,
    ) {
        self.collect_refusal_said = false;
        if after.is_some() {
            self.acked = after;
            self.placed.retain(|(cursor, _)| Some(*cursor) > after);
        }
        let more = page.next.is_some();
        let mut fresh = false;
        for report in page.entries {
            let seq = report.cursor.seq();
            if self.high.is_some_and(|high| seq <= high) {
                continue;
            }
            self.high = Some(seq);
            fresh = true;
            self.held.push_back(Held { report, away });
        }
        self.collect_soon = more && fresh;
        if !more {
            self.away = false;
        }
        self.place(now, conv);
    }

    fn collect_failed(&mut self, e: &Failure, conv: &mut Conversation) {
        if !e.unknown() {
            return;
        }
        if !self.collect_refusal_said {
            self.say(conv, &text::outcome_unknown_line(Unknown::Collect));
            self.collect_refusal_said = true;
        }
        self.high = self.acked;
        self.placed.clear();
    }

    /// Moves collected reports into the conversation, oldest first, stopping
    /// before one that would push out a report not yet seen.
    fn place(&mut self, now: u64, conv: &mut Conversation) {
        while let Some((task, away)) = self.held.front().map(|h| (h.report.task.clone(), h.away)) {
            let n = self.number_of(&task, now);
            let Some(front) = self.held.front() else {
                return;
            };
            let report = &front.report;
            let mut head = format!("{} #{n}", self.agent);
            if away {
                head.push_str(" · ");
                head.push_str(text::AWAY);
            }
            let body: &str = match report.close {
                Some(close) => text::close_line(close),
                None => report.text.expose(),
            };
            if conv.would_drop_unseen(head.len() + 1 + body.len()) {
                return;
            }
            let (entry, _) = report_entry(&head, body);
            let Ok(id) = conv.push(EntryKind::Report, &entry) else {
                return;
            };
            let Some(Held { report, .. }) = self.held.pop_front() else {
                return;
            };
            self.placed.push_back((report.cursor.seq(), id));
            if let Some(at) = self.index_of(&report.task) {
                let task = &mut self.tasks[at];
                task.placed = true;
                if let (Some(close), Some(view)) = (report.close, task.view.as_mut()) {
                    view.state = TaskState::Closed;
                    view.close = Some(close);
                }
            }
        }
    }

    fn index_of(&self, task: &TaskRef) -> Option<usize> {
        self.tasks.iter().position(|t| t.task == *task)
    }

    /// The task's number, numbering it now when it is new.
    fn number_of(&mut self, task: &TaskRef, now: u64) -> u32 {
        match self.index_of(task) {
            Some(at) => self.tasks[at].number,
            None => self.number(task.clone(), None, now, false),
        }
    }

    fn number(&mut self, task: TaskRef, view: Option<TaskView>, now: u64, mine: bool) -> u32 {
        let number = u32::try_from(self.tasks.len() + 1).unwrap_or(u32::MAX);
        self.tasks.push(Task {
            number,
            task,
            view,
            polled_at: now,
            placed: false,
            gone: false,
            mine,
        });
        number
    }

    fn polled(
        &mut self,
        from: Option<u64>,
        pages: u32,
        page: TaskPage,
        now: u64,
        conv: &mut Conversation,
    ) {
        for view in page.entries {
            self.swept.insert(view.task.clone());
            self.see(view, now, conv);
        }
        match page.next {
            Some(next) if pages < SWEEP_PAGES => self.sweep = Some((next, from, pages + 1)),
            Some(_) => {}
            None => {
                self.adopt = false;
                for task in &mut self.tasks {
                    let listed_range = task.cursor().is_some_and(|c| from.is_none_or(|f| c > f));
                    if task.shown() && listed_range && !self.swept.contains(&task.task) {
                        task.gone = true;
                    }
                }
            }
        }
    }

    /// A view from a poll: an update, or a task first shown now when it is open.
    fn see(&mut self, view: TaskView, now: u64, conv: &mut Conversation) {
        if self.index_of(&view.task).is_some() {
            return self.update(view, now, conv);
        }
        if matches!(
            view.state,
            TaskState::Queued | TaskState::Working | TaskState::Held | TaskState::Reported
        ) {
            self.number(view.task.clone(), None, now, self.adopt);
            self.update(view, now, conv);
        }
    }

    fn update(&mut self, view: TaskView, now: u64, conv: &mut Conversation) {
        let Some(at) = self.index_of(&view.task) else {
            return;
        };
        let task = &mut self.tasks[at];
        let was = task.state();
        let state = view.state;
        task.view = Some(view);
        task.polled_at = now;
        task.gone = false;
        if was == Some(state) || task.placed {
            return;
        }
        let n = task.number;
        if state == TaskState::Held {
            if !self.plain {
                self.say(conv, &format!("#{n} {}", text::held_line()));
            }
        } else if self.announce {
            self.say(conv, &format!("#{n} {}", text::state_word(state)));
        }
    }

    fn listed(&mut self, opening: bool, all: Vec<TaskView>, now: u64, conv: &mut Conversation) {
        if opening {
            for view in all {
                self.see(view, now, conv);
            }
            return;
        }
        if all.is_empty() {
            self.say(conv, &format!("you have no tasks with {}", self.agent));
        }
        for view in all {
            let n = match self.index_of(&view.task) {
                Some(at) => self.tasks[at].number,
                None => self.number(view.task.clone(), None, now, false),
            };
            let mut line = format!("#{n} {}", text::state_word(view.state));
            if let Some(close) = view.close {
                line.push_str(": ");
                line.push_str(text::close_line(close));
            }
            self.update(view, now, conv);
            self.say(conv, &line);
        }
    }

    fn submitted(
        &mut self,
        view: TaskView,
        unbound: &[Unbound],
        now: u64,
        conv: &mut Conversation,
    ) {
        let echo = text::echo_lines(&view.bindings, &view.reach, unbound);
        let others = self.tasks.iter().any(Task::open);
        let n = match self.index_of(&view.task) {
            Some(at) => {
                self.tasks[at].mine = true;
                self.tasks[at].number
            }
            None => self.number(view.task.clone(), None, now, true),
        };
        let quiet = self.announce;
        self.announce = false;
        self.update(view, now, conv);
        self.announce = quiet;
        if others {
            self.say(
                conv,
                &format!("started a new task #{n} (use /add <n> to add to a running one)"),
            );
        } else {
            self.say(conv, &format!("#{n} submitted"));
        }
        for line in &echo {
            self.say(conv, line);
        }
    }

    /// Advances the clock: the spinner, the elapsed times, and any report
    /// waiting for room. True when the screen changed.
    pub fn tick(&mut self, now: u64, conv: &mut Conversation) -> bool {
        let waiting = self.held.len();
        self.place(now, conv);
        let mut said = false;
        while let Some(line) = self.unsaid.front() {
            if conv.push(EntryKind::Notice, line).is_err() {
                break;
            }
            self.unsaid.pop_front();
            said = true;
        }
        if self.unsaid.is_empty() {
            self.folded = false;
        }
        let before = std::mem::take(&mut self.status);
        self.refresh(now);
        said || before != self.status || waiting != self.held.len()
    }

    /// The login ended: say so once and poll no more.
    pub fn stop(&mut self, line: &str, conv: &mut Conversation) {
        if !self.stopped {
            self.say(conv, line);
            self.lost = self.count_queued(Asked::steering)
                + usize::from(self.flight.as_ref().is_some_and(Asked::steering));
        }
        self.stopped = true;
        self.flight = None;
        self.queue.clear();
        self.status.clear();
    }

    /// Whether a session without a screen may end: nothing sent is unanswered,
    /// and with `wait` every task it submitted has its report or close shown
    /// and acknowledged.
    pub fn settled(&self, wait: bool) -> bool {
        if self.stopped {
            return true;
        }
        if self.flight.is_some() || !self.queue.is_empty() || self.sweep.is_some() {
            return false;
        }
        let unacked = !self.placed.is_empty() && self.connection == Connection::Connected;
        if !wait {
            return !unacked;
        }
        let pending = self.tasks.iter().any(|t| t.mine && !t.placed && !t.gone);
        !pending && !unacked && self.held.is_empty()
    }

    /// Asks for the acknowledging collect now rather than at its time.
    pub fn hurry(&mut self) {
        if !self.placed.is_empty() {
            self.collect_soon = true;
        }
    }

    /// A notice the conversation has no room for now is kept and said later.
    fn say(&mut self, conv: &mut Conversation, line: &str) {
        if !self.unsaid.is_empty() || conv.push(EntryKind::Notice, line).is_err() {
            self.defer(line);
        }
    }

    /// Keeps a notice for later, in order; past [`UNSAID_CAP`] the rest are one line.
    fn defer(&mut self, line: &str) {
        if self.unsaid.len() < UNSAID_CAP {
            self.unsaid.push_back(line.to_owned());
        } else if !self.folded {
            self.unsaid.push_back(text::MORE_NOTICES.to_owned());
            self.folded = true;
        }
    }

    fn refresh(&mut self, now: u64) {
        let lines: Vec<String> = self
            .tasks
            .iter()
            .filter(|t| t.shown())
            .map(|t| self.status_of(t, now))
            .collect();
        self.status = lines;
    }

    fn running(task: &Task) -> bool {
        matches!(task.state(), Some(TaskState::Queued | TaskState::Working))
    }

    fn elapsed_of(task: &Task, now: u64) -> u64 {
        let base = task.view.as_ref().map_or(0, |v| v.elapsed_secs);
        if Self::running(task) {
            base.saturating_add(now.saturating_sub(task.polled_at) / 1000)
        } else {
            base
        }
    }

    fn status_of(&self, task: &Task, now: u64) -> String {
        let glyph = if Self::running(task) {
            let at = usize::try_from(now / SPIN_MS).unwrap_or(0) % SPINNER.len();
            SPINNER[at]
        } else {
            '·'
        };
        let state = task.state().map_or("", text::state_word);
        format!(
            "{glyph} #{} {state} {}",
            task.number,
            text::elapsed(Self::elapsed_of(task, now))
        )
    }

    fn full_status(&self, task: &Task, now: u64) -> String {
        let Some(view) = task.view.as_ref() else {
            return format!("#{}", task.number);
        };
        let mut line = format!("#{} {}", task.number, text::state_word(view.state));
        if let Some(close) = view.close {
            line.push_str(": ");
            line.push_str(text::close_line(close));
        }
        line.push_str(&format!(
            " · {} elapsed · {} action{}",
            text::elapsed(Self::elapsed_of(task, now)),
            view.actions,
            if view.actions == 1 { "" } else { "s" }
        ));
        if !view.bindings.is_empty() {
            let names: Vec<String> = view.bindings.iter().map(text::binding_name).collect();
            line.push_str(" · bound: ");
            line.push_str(&names.join(", "));
        }
        line
    }
}

/// Where a buffer was allocated, to prove it never moved or grew.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Alloc {
    pub ptr: usize,
    pub cap: usize,
}

pub fn alloc_of(s: &str, cap: usize) -> Alloc {
    Alloc {
        ptr: s.as_ptr() as usize,
        cap,
    }
}

/// `parts` in one zeroizing buffer allocated at `len` bytes, and where it was allocated.
pub fn joined(len: usize, parts: &[&str]) -> (Zeroizing<String>, Alloc) {
    let mut out = Zeroizing::new(String::with_capacity(len));
    let at = alloc_of(&out, out.capacity());
    for part in parts {
        out.push_str(part);
    }
    (out, at)
}

fn add_copy(add: &str) -> (Zeroizing<String>, Alloc) {
    joined(add.len(), &[add])
}

fn report_entry(head: &str, body: &str) -> (Zeroizing<String>, Alloc) {
    joined(head.len() + 1 + body.len(), &[head, "\n", body])
}

fn read_failure(e: &Failure) -> String {
    match e {
        Failure::Refused { .. } => "the kernel refused it".into(),
        Failure::Unreachable { .. } => "the kernel could not be reached; try again".into(),
        Failure::Protocol(_) => "the kernel's answer could not be read; try again".into(),
        Failure::NoIdentity => "no plane identity could be had; try again".into(),
        Failure::Clock => {
            "the system clock reads before 1970; set the clock, then try again".into()
        }
        Failure::NotSent(why) => why.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::{TaskClose, TaskId};

    fn task(n: u8) -> TaskRef {
        TaskRef::from_id(&TaskId([n; 16]))
    }

    fn view(n: u8, seq: u64, state: TaskState) -> TaskView {
        TaskView {
            task: task(n),
            agent: "hobi".into(),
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

    fn report(n: u8, seq: u64, text: &str, close: Option<TaskClose>) -> TaskReportView {
        TaskReportView {
            task: task(n),
            agent: "hobi".into(),
            close,
            text: SecretText::from(Zeroizing::new(text.into())),
            at_secs: 0,
            cursor: TaskCursor::from_seq(seq),
        }
    }

    fn reports(entries: Vec<TaskReportView>) -> Result<Answer, Failure> {
        Ok(Answer::Reports(TaskReportPage {
            entries,
            next: None,
        }))
    }

    fn page(entries: Vec<TaskView>, next: Option<u64>) -> Result<Answer, Failure> {
        Ok(Answer::Page(TaskPage {
            entries,
            next: next.map(TaskCursor::from_seq),
        }))
    }

    const REFUSED: Failure = Failure::Refused {
        outcome_unknown: true,
    };

    struct Run {
        book: Book,
        conv: Conversation,
        now: u64,
    }

    impl Run {
        fn with(
            standing: Standing,
            announce: bool,
            away: Vec<TaskReportView>,
            open: Vec<TaskView>,
        ) -> Run {
            let mut run = Run {
                book: Book::new("hobi", standing, announce),
                conv: Conversation::new(1 << 20, 4096),
                now: 0,
            };
            let _ = run.op();
            run.answer(reports(away));
            let _ = run.op();
            run.answer(Ok(Answer::Tasks(open)));
            run
        }

        fn new(standing: Standing) -> Run {
            Run::with(standing, false, vec![], vec![])
        }

        fn op(&mut self) -> Op {
            match self.book.next_op(self.now, &self.conv) {
                Some(op) => op,
                None => panic!("no op due at {}", self.now),
            }
        }

        fn answer(&mut self, answer: Result<Answer, Failure>) {
            self.book.done(answer, self.now, &mut self.conv);
        }

        fn enter(&mut self, line: &str) {
            self.book
                .enter(Zeroizing::new(line.into()), self.now, &mut self.conv);
        }

        fn submit(&mut self, line: &str, n: u8, seq: u64) {
            self.enter(line);
            let _ = self.op();
            self.answer(Ok(Answer::Submitted(
                view(n, seq, TaskState::Queued),
                vec![],
            )));
        }

        fn draw_all(&mut self) {
            if let (Some(first), Some(last)) = (self.conv.first(), self.conv.last()) {
                self.conv.seen(first, last);
            }
        }

        fn wait(&mut self, ms: u64) {
            self.now += ms;
            self.book.tick(self.now, &mut self.conv);
        }
    }

    fn refused(run: &mut Run, line: &str) {
        run.enter(line);
        let _ = run.op();
        run.answer(Err(REFUSED));
    }

    fn full_run() -> Run {
        let mut run = Run {
            book: Book::new("hobi", Standing::Enrolled, false),
            conv: Conversation::new(3 * 256, 256),
            now: 0,
        };
        let _ = run.op();
        run.answer(reports(vec![report(1, 1, &"a".repeat(700), None)]));
        let _ = run.op();
        run.answer(Ok(Answer::Tasks(vec![])));
        run
    }

    #[test]
    fn stop_all_says_what_stopped_what_was_dropped_and_whether_every_component_confirmed() {
        let mut run = Run::new(Standing::Enrolled);
        run.submit("one", 1, 1);
        for applied in [true, false] {
            run.enter("/stop all");
            let _ = run.op();
            run.answer(Ok(Answer::StoppedAll(maknae_proto::StoppedAllView {
                stopped: 1,
                dropped: 2,
                aborted: 0,
                applied,
            })));
            assert!(run.book.reread, "the tasks are read again");
            run.book.reread = false;
        }
    }

    #[test]
    fn an_unreachable_kernel_changes_only_the_header_and_resumes() {
        let mut run = Run::new(Standing::Enrolled);
        run.submit("one", 1, 1);
        run.now = 1_000;
        let _ = run.op();
        run.answer(page(vec![view(1, 1, TaskState::Working)], None));
        run.now = 2_000;
        let _ = run.op();
        run.answer(Err(Failure::Unreachable { after_write: false }));
        assert_eq!(run.book.tasks.len(), 1, "no task is invented");
        assert_eq!(
            run.book.tasks[0].state(),
            Some(TaskState::Working),
            "no state is invented"
        );
        run.now = 3_000;
        match run.op() {
            Op::Poll { .. } => run.answer(page(vec![view(1, 1, TaskState::Working)], None)),
            Op::Collect { .. } => run.answer(reports(vec![])),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_add_copy_never_grows() {
        let (copy, at) = add_copy("the logs too \u{1F600}");
        assert_eq!(alloc_of(&copy, copy.capacity()), at);
        assert_eq!(copy.as_str(), "the logs too \u{1F600}");
    }

    #[test]
    fn a_report_entry_never_grows() {
        let (entry, at) = report_entry("hobi #1 · while you were away", "done ✓\nnext");
        assert_eq!(alloc_of(&entry, entry.capacity()), at);
        assert_eq!(
            entry.as_str(),
            "hobi #1 · while you were away\ndone ✓\nnext"
        );
    }

    #[test]
    fn deferred_notices_past_the_bound_fold_into_one_line() {
        let mut run = full_run();
        let cap = run.book.unsaid.capacity();
        for n in 0..12 {
            refused(&mut run, if n % 2 == 0 { "/stop 1" } else { "/drop 1" });
        }
        assert_eq!(run.book.unsaid.capacity(), cap, "the queue never grows");
        for _ in 0..20 {
            run.draw_all();
            run.wait(100);
        }
    }

    #[test]
    fn a_closed_task_first_seen_by_a_poll_is_not_numbered() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Closed)],
        );
        assert!(run.book.tasks.is_empty());
        run.enter("/status 1");
    }

    #[test]
    fn list_numbers_each_task_and_names_its_close() {
        let mut run = Run::new(Standing::Enrolled);
        run.enter("/list");
        let _ = run.op();
        run.answer(Ok(Answer::Tasks(vec![])));
        run.submit("one", 1, 1);
        run.enter("/list");
        let _ = run.op();
        let mut stopped = view(2, 2, TaskState::Closed);
        stopped.close = Some(TaskClose::Stopped);
        run.answer(Ok(Answer::Tasks(vec![
            view(1, 1, TaskState::Working),
            stopped,
        ])));
        assert_eq!(run.book.tasks.len(), 2);
        assert_eq!(run.book.tasks[1].task, task(2));
    }

    #[test]
    fn a_submit_answered_with_a_task_already_known_keeps_its_number() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working)],
        );
        assert!(!run.book.tasks[0].mine);
        run.submit("one", 1, 1);
        assert_eq!(run.book.tasks.len(), 1);
        assert!(run.book.tasks[0].mine);
    }

    #[test]
    fn a_drop_answered_for_another_task_leaves_the_dropped_one_shown() {
        let mut run = Run::new(Standing::Enrolled);
        run.submit("one", 1, 1);
        run.enter("/drop 1");
        let _ = run.op();
        run.answer(Ok(Answer::View(view(9, 9, TaskState::Closed))));
        assert_eq!(run.book.tasks.len(), 1);
        assert!(!run.book.tasks[0].gone);
    }

    #[test]
    fn status_of_a_task_known_only_by_its_report_is_its_number() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![report(1, 1, "done", None)],
            vec![],
        );
        run.enter("/status 1");
        let _ = run.op();
        run.answer(Ok(Answer::View(view(2, 2, TaskState::Working))));
        assert_eq!(run.book.tasks.len(), 1);
    }

    #[test]
    fn an_add_with_no_room_in_the_conversation_is_refused_and_said_once_there_is() {
        let mut run = full_run();
        run.enter(&format!("/add 1 {}", "m".repeat(100)));
        assert_eq!(run.book.unsaid, [text::CONVERSATION_FULL]);
        run.book.tick(run.now, &mut run.conv);
        assert_eq!(run.book.unsaid, [text::CONVERSATION_FULL]);
        run.draw_all();
        run.book.tick(run.now, &mut run.conv);
        assert!(run.book.unsaid.is_empty());
    }
}
