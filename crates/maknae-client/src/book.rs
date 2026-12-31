use super::command::{parse, Parsed};
use super::notice::{Cause, Notice, Sent, Steer, TaskDetail, TaskLine};
use crate::store::{Conversation, EntryId, Who, NOTICE_BYTES};
use crate::{joined, Alloc, Repo, Unbound, Untrusted};
use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use maknae_proto::{
    AgentStanding, Binding, BoardUnseen, ReachSummary, SecretText, TaskCursor, TaskPage, TaskRef,
    TaskReportPage, TaskReportView, TaskState, TaskView,
};
use zeroize::Zeroizing;

mod named;
pub(crate) mod unsaid;
use named::Named;
use unsaid::Unsaid;

pub const POLL_EVERY_MS: u64 = 1_000;
pub const COLLECT_OPEN_MS: u64 = 2_000;
pub const COLLECT_IDLE_MS: u64 = 5_000;
/// The most `TaskList` pages one poll follows before the next poll starts over.
pub const SWEEP_PAGES: u32 = 16;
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
    /// `task` narrows the collect, and its acknowledgement, to that task's record.
    Collect {
        after: Option<TaskCursor>,
        task: Option<TaskRef>,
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
    /// The agents the person may task, and how many entries the list left out undecided.
    Agents {
        entries: Vec<maknae_proto::AgentEntry>,
        undecided: u32,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Failure {
    Refused {
        outcome_unknown: bool,
    },
    Unreachable {
        maybe_sent: bool,
    },
    /// The answer could not be read.
    Unreadable,
    Clock,
    /// The connection refused before sending, for this reason.
    NotSent(Untrusted),
}

impl Failure {
    /// Whether the verb may have taken effect although no answer says so.
    pub(crate) fn unknown(&self) -> bool {
        match self {
            Failure::Refused { outcome_unknown } => *outcome_unknown,
            Failure::Unreachable { maybe_sent } => *maybe_sent,
            Failure::Unreadable => true,
            Failure::Clock | Failure::NotSent(_) => false,
        }
    }
}

/// What the person asked for, already in parts; nothing in it is parsed.
pub enum Action {
    Submit {
        text: Zeroizing<String>,
    },
    Add {
        task: Option<u32>,
        text: Zeroizing<String>,
    },
    Stop {
        task: Option<u32>,
    },
    StopAll,
    Drop {
        task: Option<u32>,
    },
    Status {
        task: Option<u32>,
    },
    List,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entered {
    Stay,
    Leave,
}

/// The connection, as the last answer or failure left it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    Connecting,
    Connected,
    Unreachable,
    Unreadable,
    Clock,
}

/// Task numbers, one sequence however many books share it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Numbers(Arc<AtomicU32>);

impl Numbers {
    /// 1, 2, and so on; stays at `u32::MAX`.
    pub(crate) fn take(&self) -> u32 {
        match self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        {
            Ok(n) => n + 1,
            Err(n) => n,
        }
    }
}

/// What the verb in flight was, to read its answer.
#[derive(Debug)]
enum Asked {
    Collect {
        after: Option<u64>,
        away: bool,
    },
    /// The acknowledgement of one placed report.
    Ack {
        task: TaskRef,
        cursor: u64,
    },
    /// The report of one session task.
    Read,
    /// The oldest page of the agent's reports.
    Inbox,
    Poll {
        from: Option<u64>,
        pages: u32,
    },
    ListAll {
        opening: bool,
    },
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
            Asked::Collect { .. }
                | Asked::Ack { .. }
                | Asked::Read
                | Asked::Inbox
                | Asked::Poll { .. }
                | Asked::ListAll { opening: true }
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
    /// Its report is read for this session.
    here: bool,
}

impl Task {
    fn state(&self) -> Option<TaskState> {
        self.view.as_ref().map(|v| v.state)
    }

    /// Shown with an indicator.
    fn shown(&self) -> bool {
        !self.placed
            && !self.gone
            && match self.state() {
                Some(TaskState::Queued | TaskState::Working | TaskState::Held) => true,
                Some(TaskState::Reported) => self.here,
                Some(TaskState::Closed) | None => false,
            }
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

    fn running(&self) -> bool {
        matches!(self.state(), Some(TaskState::Queued | TaskState::Working))
    }

    fn elapsed(&self, now: u64) -> u64 {
        let base = self.view.as_ref().map_or(0, |v| v.elapsed_secs);
        if self.running() {
            base.saturating_add(now.saturating_sub(self.polled_at) / 1000)
        } else {
            base
        }
    }

    fn line(&self, now: u64) -> TaskLine {
        TaskLine {
            number: self.number,
            state: self.state(),
            elapsed_secs: self.elapsed(now),
            running: self.running(),
        }
    }

    fn detail(&self, now: u64) -> Option<TaskDetail> {
        let view = self.view.as_ref()?;
        Some(TaskDetail {
            state: view.state,
            close: view.close,
            elapsed_secs: self.elapsed(now),
            actions: view.actions,
            bound: view.bindings.iter().map(repo).collect(),
        })
    }
}

/// A collected report not yet in the conversation.
struct Held {
    report: TaskReportView,
    away: bool,
}

/// The report plan of line mode and of a session with one agent: one collect
/// with no task reads every report, and its cursor acknowledges them.
struct Cursor {
    acked: Option<u64>,
    placed: VecDeque<(u64, EntryId)>,
    high: Option<u64>,
    collected_at: u64,
    collect_soon: bool,
    away: bool,
}

enum Plan {
    Cursor(Cursor),
    Named(Named),
}

/// The session's tasks and the verbs that keep them current: numbering, the
/// poll and collect plan, the acknowledgement cursor, and what the person is
/// told. Sends nothing itself: the caller takes each [`Op`] from
/// [`Book::next_op`] and hands its answer to [`Book::done`].
pub struct Book {
    who: Who,
    standing: Standing,
    announce: bool,
    tasks: Vec<Task>,
    queue: VecDeque<(Op, Asked)>,
    flight: Option<Asked>,
    connection: Link,
    reread: bool,
    sweep: Option<(TaskCursor, Option<u64>, u32)>,
    swept: BTreeSet<TaskRef>,
    next_poll: u64,
    plan: Plan,
    numbers: Numbers,
    held: VecDeque<Held>,
    collect_refusal_said: bool,
    stopped: bool,
    list_read: bool,
    lines: Vec<TaskLine>,
    adopt: bool,
    unsaid: Unsaid,
    warned: bool,
    lost: usize,
    not_taken: usize,
    plain: bool,
}

impl core::fmt::Debug for Book {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Book")
            .field("tasks", &self.tasks.len())
            .field("queued", &self.queue.len())
            .field("held", &self.held.len())
            .finish()
    }
}

impl Book {
    /// `announce` says each task's state changes as notices, for a front end
    /// without a standing task list.
    pub fn new(standing: Standing, announce: bool) -> Book {
        let mut queue = VecDeque::new();
        queue.push_back((
            Op::Collect {
                after: None,
                task: None,
            },
            Asked::Collect {
                after: None,
                away: true,
            },
        ));
        queue.push_back((Op::ListAll, Asked::ListAll { opening: true }));
        Book {
            who: Who(0),
            standing,
            announce,
            tasks: Vec::new(),
            queue,
            flight: None,
            connection: Link::Connecting,
            reread: false,
            sweep: None,
            swept: BTreeSet::new(),
            next_poll: 0,
            plan: Plan::Cursor(Cursor {
                acked: None,
                placed: VecDeque::new(),
                high: None,
                collected_at: 0,
                collect_soon: false,
                away: true,
            }),
            numbers: Numbers::default(),
            held: VecDeque::new(),
            collect_refusal_said: false,
            stopped: false,
            list_read: false,
            lines: Vec::new(),
            adopt: false,
            unsaid: Unsaid::new(),
            warned: false,
            lost: 0,
            not_taken: 0,
            plain: announce,
        }
    }

    /// The shown tasks as of the last call that read the clock; none once signed out.
    pub fn tasks(&self) -> Vec<TaskLine> {
        self.lines.clone()
    }

    /// Whether an answer has given the whole task list, so the tasks counted are
    /// all of them; false once signed out.
    pub fn list_read(&self) -> bool {
        self.list_read && !self.stopped
    }

    pub fn standing(&self) -> Standing {
        self.standing
    }

    pub fn link(&self) -> Link {
        self.connection
    }

    /// Collected reports waiting for room in the conversation.
    pub fn reports_waiting(&self) -> usize {
        self.held.len()
    }

    /// Notices waiting for room in the conversation.
    pub fn notices_waiting(&self) -> usize {
        self.unsaid.waiting()
    }

    /// Whether an indicator is on screen, so the spinner turns.
    pub fn animating(&self) -> bool {
        !self.stopped && self.tasks.iter().any(Task::shown)
    }

    /// Whether the session polls no more (its login ended).
    pub fn stopped(&self) -> bool {
        self.stopped
    }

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
        self.say(
            conv,
            Notice::Unanswered(u32::try_from(n).unwrap_or(u32::MAX)),
        );
        Entered::Stay
    }

    /// The numbers of the shown tasks that are on hold; none once signed out.
    pub fn held(&self) -> Vec<u32> {
        self.tasks
            .iter()
            .filter(|t| !self.stopped && t.shown() && t.state() == Some(TaskState::Held))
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
            let steering = matches!(
                parsed,
                Parsed::Request
                    | Parsed::Add { .. }
                    | Parsed::Stop(_)
                    | Parsed::StopAll
                    | Parsed::Drop(_)
            );
            self.refuse_signed_out(steering, conv);
            return Entered::Stay;
        }
        let entered = match parsed {
            Parsed::Empty => Entered::Stay,
            Parsed::Request => {
                self.submit(line, conv);
                Entered::Stay
            }
            Parsed::Add { number, text } => {
                self.add(number, &line[text], &line, conv);
                Entered::Stay
            }
            Parsed::Stop(number) => {
                self.steer(number, conv, Steer::Stop, stop_op);
                Entered::Stay
            }
            Parsed::Drop(number) => {
                self.steer(number, conv, Steer::Drop, drop_op);
                Entered::Stay
            }
            Parsed::StopAll => {
                self.stop_all();
                Entered::Stay
            }
            Parsed::Status(number) => {
                self.status(number, now, conv);
                Entered::Stay
            }
            Parsed::List => {
                self.list();
                Entered::Stay
            }
            Parsed::Bye => self.leave(conv),
            Parsed::Help => {
                self.say(conv, Notice::Help);
                Entered::Stay
            }
            Parsed::Unknown => {
                self.say(conv, Notice::UnknownCommand);
                Entered::Stay
            }
            Parsed::Usage(command) => {
                self.say(conv, Notice::Usage(command));
                Entered::Stay
            }
        };
        self.refresh(now);
        entered
    }

    /// An action from a front end that has its own commands. A text that is
    /// only white space is ignored.
    pub fn act(&mut self, action: Action, now: u64, conv: &mut Conversation) -> Entered {
        self.warned = false;
        if let Action::Submit { text } | Action::Add { text, .. } = &action {
            if text.trim().is_empty() {
                return Entered::Stay;
            }
        }
        if self.stopped {
            let steering = match action {
                Action::Submit { .. }
                | Action::Add { .. }
                | Action::Stop { .. }
                | Action::StopAll
                | Action::Drop { .. } => true,
                Action::Status { .. } | Action::List => false,
            };
            self.refuse_signed_out(steering, conv);
            return Entered::Stay;
        }
        match action {
            Action::Submit { text } => self.submit(text, conv),
            Action::Add { task, text } => self.add(task, &text, &text, conv),
            Action::Stop { task } => self.steer(task, conv, Steer::Stop, stop_op),
            Action::Drop { task } => self.steer(task, conv, Steer::Drop, drop_op),
            Action::StopAll => self.stop_all(),
            Action::Status { task } => self.status(task, now, conv),
            Action::List => self.list(),
        }
        self.refresh(now);
        Entered::Stay
    }

    fn refuse_signed_out(&mut self, steering: bool, conv: &mut Conversation) {
        if steering {
            self.not_taken += 1;
        }
        self.say(conv, Notice::SignedOutNotSent);
    }

    fn stop_all(&mut self) {
        self.stopping_all();
        self.queue.push_back((Op::StopAll, Asked::StopAll));
    }

    /// A stop of all work is on its way: every open task becomes a session task.
    pub(crate) fn stopping_all(&mut self) {
        for task in self.tasks.iter_mut().filter(|t| t.open()) {
            task.here = true;
        }
    }

    fn list(&mut self) {
        self.queue
            .push_back((Op::ListAll, Asked::ListAll { opening: false }));
    }

    /// A request: `shown` is what its entry shows.
    fn submit(&mut self, shown: Zeroizing<String>, conv: &mut Conversation) {
        if let Some(refusal) = self.refuse_tasking() {
            self.refuse(conv, refusal);
        } else if conv.push_request(self.who, None, &shown).is_err() {
            self.refuse(conv, Notice::ConversationFull);
        } else {
            let text = SecretText::from(shown);
            self.queue.push_back((Op::Submit { text }, Asked::Submit));
        }
    }

    fn status(&mut self, number: Option<u32>, now: u64, conv: &mut Conversation) {
        let Some(n) = number else {
            let lines: Vec<TaskLine> = self
                .tasks
                .iter()
                .filter(|t| t.shown())
                .map(|t| t.line(now))
                .collect();
            if lines.is_empty() {
                self.say(conv, Notice::NoOpenTasks);
            }
            for task in lines {
                self.say(conv, Notice::Status { task, at_ms: now });
            }
            return;
        };
        match self.task_index(n) {
            Some(at) => {
                let task = self.tasks[at].task.clone();
                self.queue
                    .push_back((Op::Status { task }, Asked::Status(n)));
            }
            None => self.say(conv, Notice::NoSuchTask(n)),
        }
    }

    fn refuse_tasking(&self) -> Option<Notice> {
        match self.standing {
            Standing::Enrolled => None,
            Standing::Withdrawn => Some(Notice::Withdrawn),
            Standing::Removed | Standing::Contained => self.refuse_steering(),
        }
    }

    fn refuse_steering(&self) -> Option<Notice> {
        match self.standing {
            Standing::Enrolled | Standing::Withdrawn => None,
            Standing::Removed => Some(Notice::AgentRemoved),
            Standing::Contained => Some(Notice::AgentContained),
        }
    }

    /// An add of `add` to task `number`: `shown` is what its entry shows.
    fn add(&mut self, number: Option<u32>, add: &str, shown: &str, conv: &mut Conversation) {
        if let Some(refusal) = self.refuse_tasking() {
            return self.refuse(conv, refusal);
        }
        let Some((n, task)) = self.target(number, conv, Steer::Add) else {
            return;
        };
        if conv.push_request(self.who, Some(n), shown).is_err() {
            return self.refuse(conv, Notice::ConversationFull);
        }
        self.make_here(&task);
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

    fn steer(
        &mut self,
        number: Option<u32>,
        conv: &mut Conversation,
        steer: Steer,
        op: fn(TaskRef, u32) -> (Op, Asked),
    ) {
        if let Some(refusal) = self.refuse_steering() {
            return self.refuse(conv, refusal);
        }
        let Some((n, task)) = self.target(number, conv, steer) else {
            return;
        };
        if steer == Steer::Stop {
            self.make_here(&task);
        }
        self.queue.push_back(op(task, n));
    }

    /// Task `number`, or with none the newest open task.
    fn target(
        &mut self,
        number: Option<u32>,
        conv: &mut Conversation,
        steer: Steer,
    ) -> Option<(u32, TaskRef)> {
        if number.is_none() && self.number_pending() {
            self.refuse(conv, Notice::NoNumberYet);
            return None;
        }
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
                self.refuse(conv, Notice::NoSuchTask(n));
                None
            }
            (None, None) => {
                self.refuse(conv, Notice::NoOpenTask(steer));
                None
            }
        }
    }

    fn refuse(&mut self, conv: &mut Conversation, why: Notice) {
        self.not_taken += 1;
        self.say(conv, why);
    }

    /// Whether a submit is queued, in flight, or of unknown outcome and not yet
    /// settled by its re-read, so the newest open task may not be the last one asked for.
    fn number_pending(&self) -> bool {
        let lost = match &self.plan {
            Plan::Cursor(_) => self.adopt,
            Plan::Named(named) => named.adopting(),
        };
        lost || matches!(self.flight, Some(Asked::Submit))
            || self
                .queue
                .iter()
                .any(|(_, asked)| matches!(asked, Asked::Submit))
    }

    fn task_index(&self, n: u32) -> Option<usize> {
        self.tasks.iter().position(|t| t.number == n)
    }

    fn make_here(&mut self, task: &TaskRef) {
        if let Some(at) = self.index_of(task) {
            self.tasks[at].here = true;
        }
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
        let shown = self.tasks.iter().any(Task::shown);
        if self.sweep.is_some() {
            return self.poll(now, shown);
        }
        let every = if shown {
            COLLECT_OPEN_MS
        } else {
            COLLECT_IDLE_MS
        };
        let upto = self.ack_upto(conv);
        if let Plan::Cursor(c) = &mut self.plan {
            if self.held.is_empty() && (c.collect_soon || now >= c.collected_at + every) {
                c.collect_soon = false;
                let after = upto.filter(|upto| Some(*upto) != c.acked);
                self.flight = Some(Asked::Collect {
                    after,
                    away: c.away,
                });
                return Some(Op::Collect {
                    after: after.map(TaskCursor::from_seq),
                    task: None,
                });
            }
        }
        self.poll(now, shown)
    }

    /// The sweep's next page, or a poll when one is due.
    fn poll(&mut self, now: u64, shown: bool) -> Option<Op> {
        if let Some((after, from, pages)) = self.sweep.take() {
            self.flight = Some(Asked::Poll { from, pages });
            return Some(Op::Poll { after: Some(after) });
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
    /// task, or with none shown after the newest known one (under the named
    /// plan, the newest listed), so a task a lost answer may have created is
    /// still found.
    fn poll_from(&self) -> Option<u64> {
        let oldest = self
            .tasks
            .iter()
            .filter(|t| t.shown())
            .filter_map(Task::cursor)
            .min();
        match (&self.plan, oldest) {
            (Plan::Cursor(_), Some(oldest)) => oldest.checked_sub(1),
            (Plan::Cursor(_), None) => self.tasks.iter().filter_map(Task::cursor).max(),
            (Plan::Named(named), oldest) => named.poll_from(oldest),
        }
    }

    /// The newest report cursor every report up to which has been on screen.
    fn ack_upto(&self, conv: &Conversation) -> Option<u64> {
        let Plan::Cursor(c) = &self.plan else {
            return None;
        };
        let mut upto = c.acked;
        for (cursor, id) in &c.placed {
            if !conv.was_seen(*id) {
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
        match (&asked, &mut self.plan) {
            (Asked::Collect { .. }, Plan::Cursor(c)) => c.collected_at = now,
            (Asked::Poll { .. }, _) => self.next_poll = now + POLL_EVERY_MS,
            _ => {}
        }
        if let Some(link) = link_of(answer.as_ref().map(|_| ())) {
            self.connection = link;
        }
        match (asked, answer) {
            (Asked::Collect { after, away }, Ok(Answer::Reports(page))) => {
                self.collected(after, away, page, now, conv)
            }
            (Asked::Collect { .. }, Err(e)) => self.collect_failed(&e, conv),
            (Asked::Poll { from, pages }, Ok(Answer::Page(page))) => {
                self.polled(from, pages, page, now, conv)
            }
            (Asked::Poll { .. }, Err(_)) => self.poll_failed(now),
            (Asked::ListAll { opening }, Ok(Answer::Tasks(all))) => {
                self.listed(opening, all, now, conv)
            }
            (Asked::ListAll { opening: false } | Asked::Status(_), Err(e)) => {
                self.say(conv, Notice::ReadFailed(e))
            }
            (Asked::ListAll { opening: true }, Err(_)) => match &mut self.plan {
                Plan::Cursor(_) => self.reread = true,
                Plan::Named(named) => named.list_failed(now),
            },
            (asked @ (Asked::Ack { .. } | Asked::Read | Asked::Inbox), answer) => {
                self.named_done(asked, answer, now, conv)
            }
            (Asked::Submit, Ok(Answer::Submitted(view, unbound))) => {
                self.submitted(view, unbound, now, conv)
            }
            (Asked::Add(n), Ok(Answer::View(view))) => {
                self.update(view, now, conv);
                self.say(conv, Notice::Added(n));
            }
            (Asked::Add(n), Ok(Answer::Added(view, unbound))) => {
                let echo = echo(&view.bindings, &view.reach, unbound);
                self.update(view, now, conv);
                self.say(conv, Notice::Added(n));
                for notice in echo {
                    self.say(conv, notice);
                }
            }
            (Asked::Stop(n), Ok(Answer::View(view))) => {
                self.update(view, now, conv);
                self.say(conv, Notice::Stopped(n));
            }
            (Asked::Drop(n), Ok(Answer::View(view))) => {
                let task = view.task.clone();
                self.update(view, now, conv);
                if let Some(at) = self.index_of(&task) {
                    self.tasks[at].gone = true;
                }
                self.say(conv, Notice::Dropped(n));
            }
            (Asked::StopAll, Ok(Answer::StoppedAll(all))) => {
                self.say(
                    conv,
                    Notice::StoppedAll {
                        stopped: all.stopped,
                        dropped: all.dropped,
                        aborted: all.aborted,
                    },
                );
                self.say(conv, Notice::StopAllApplied(all.applied));
                self.reread = true;
            }
            (Asked::Status(n), Ok(Answer::View(view))) => {
                self.update(view, now, conv);
                if let Some(at) = self.task_index(n) {
                    let detail = self.tasks[at].detail(now);
                    self.say(conv, Notice::Detail(n, detail));
                }
            }
            (Asked::Submit, Err(e)) => self.steer_failed(Sent::Submit, &e, conv),
            (Asked::Add(n), Err(e)) => self.steer_failed(Sent::Add(n), &e, conv),
            (Asked::Stop(n), Err(e)) => self.steer_failed(Sent::Stop(n), &e, conv),
            (Asked::Drop(n), Err(e)) => self.steer_failed(Sent::Drop(n), &e, conv),
            (Asked::StopAll, Err(e)) => self.steer_failed(Sent::StopAll, &e, conv),
            (asked, Ok(_)) => {
                self.connection = Link::Unreadable;
                self.say(conv, Notice::UnexpectedAnswer);
                match (asked, &mut self.plan) {
                    (Asked::ListAll { opening: true }, Plan::Named(named)) => {
                        named.list_failed(now)
                    }
                    (Asked::Poll { .. }, _) => self.poll_failed(now),
                    _ => self.reread = true,
                }
            }
        }
        self.refresh(now);
    }

    /// The tasks are polled again; under the named plan no sooner than [`COLLECT_IDLE_MS`].
    fn poll_failed(&mut self, now: u64) {
        self.sweep = None;
        self.reread = true;
        if matches!(self.plan, Plan::Named(_)) {
            self.next_poll = now + COLLECT_IDLE_MS;
        }
    }

    /// The person's board has `unseen` posts not yet seen; none is not said.
    pub fn unseen(&mut self, unseen: BoardUnseen, conv: &mut Conversation) {
        if unseen != BoardUnseen::Exact(0) {
            self.say(conv, Notice::BoardUnseen(unseen));
        }
    }

    fn steer_failed(&mut self, sent: Sent, e: &Failure, conv: &mut Conversation) {
        self.not_taken += 1;
        self.say(conv, steer_failure(sent, e));
        if e.unknown() {
            self.reread = true;
            if sent == Sent::Submit {
                self.lost_submit();
            }
        }
    }

    fn collected(
        &mut self,
        after: Option<u64>,
        away: bool,
        page: TaskReportPage,
        now: u64,
        conv: &mut Conversation,
    ) {
        let Plan::Cursor(c) = &mut self.plan else {
            return;
        };
        self.collect_refusal_said = false;
        if after.is_some() {
            c.acked = after;
            c.placed.retain(|(cursor, _)| Some(*cursor) > after);
        }
        let more = page.next.is_some();
        let mut fresh = false;
        for report in page.entries {
            let seq = report.cursor.seq();
            if c.high.is_some_and(|high| seq <= high) {
                continue;
            }
            c.high = Some(seq);
            fresh = true;
            self.held.push_back(Held { report, away });
        }
        c.collect_soon = more && fresh;
        if !more {
            c.away = false;
        }
        self.place(now, conv);
    }

    fn collect_failed(&mut self, e: &Failure, conv: &mut Conversation) {
        if !e.unknown() {
            return;
        }
        if !self.collect_refusal_said {
            self.say(conv, Notice::OutcomeUnknown(Sent::Collect));
            self.collect_refusal_said = true;
        }
        if let Plan::Cursor(c) = &mut self.plan {
            c.high = c.acked;
            c.placed.clear();
        }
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
            let charge = match report.close {
                Some(_) => NOTICE_BYTES,
                None => report.text.expose().len(),
            };
            if conv.would_drop_unseen(charge) {
                return;
            }
            let pushed = match report.close {
                Some(close) => conv.push_closed(self.who, n, away, close),
                None => conv.push_report(self.who, n, away, report.text.expose()),
            };
            let Ok(id) = pushed else {
                return;
            };
            let Some(Held { report, .. }) = self.held.pop_front() else {
                return;
            };
            match &mut self.plan {
                Plan::Cursor(c) => c.placed.push_back((report.cursor.seq(), id)),
                Plan::Named(named) => named.placed(&report, id),
            }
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
        let number = self.numbers.take();
        self.tasks.push(Task {
            number,
            task,
            view,
            polled_at: now,
            placed: false,
            gone: false,
            mine,
            here: mine || matches!(self.plan, Plan::Cursor(_)),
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
        self.listing(&page.entries, pages == 1);
        for view in page.entries {
            self.swept.insert(view.task.clone());
            self.see(view, now, conv);
        }
        match page.next {
            Some(next) if pages < SWEEP_PAGES => self.sweep = Some((next, from, pages + 1)),
            Some(_) => {}
            None if matches!(self.plan, Plan::Named(_)) => {
                self.list_read |= from.is_none();
                let swept = core::mem::take(&mut self.swept);
                self.listed_whole(from, &swept, now, conv);
                self.swept = swept;
            }
            None => {
                self.list_read |= from.is_none();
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
        let numbered = match view.state {
            TaskState::Queued | TaskState::Working | TaskState::Held => true,
            TaskState::Reported => matches!(self.plan, Plan::Cursor(_)),
            TaskState::Closed => false,
        };
        if numbered {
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
                self.say(conv, Notice::Held(n));
            }
        } else if self.announce {
            self.say(conv, Notice::State { task: n, state });
        }
    }

    fn listed(&mut self, opening: bool, all: Vec<TaskView>, now: u64, conv: &mut Conversation) {
        self.list_read = true;
        let whole = match self.plan {
            Plan::Cursor(_) => None,
            Plan::Named(_) => {
                self.listing(&all, true);
                Some(all.iter().map(|v| v.task.clone()).collect::<BTreeSet<_>>())
            }
        };
        self.list_views(opening, all, now, conv);
        if let Some(listed) = whole {
            self.listed_whole(None, &listed, now, conv);
        }
    }

    fn list_views(&mut self, opening: bool, all: Vec<TaskView>, now: u64, conv: &mut Conversation) {
        if opening {
            for view in all {
                self.see(view, now, conv);
            }
            return;
        }
        if all.is_empty() {
            self.say(conv, Notice::NoTasks);
        }
        for view in all {
            let n = match self.index_of(&view.task) {
                Some(at) => self.tasks[at].number,
                None => self.number(view.task.clone(), None, now, false),
            };
            let listed = Notice::Listed {
                task: n,
                state: view.state,
                close: view.close,
            };
            self.update(view, now, conv);
            self.say(conv, listed);
        }
    }

    fn submitted(
        &mut self,
        view: TaskView,
        unbound: Vec<Unbound>,
        now: u64,
        conv: &mut Conversation,
    ) {
        let echo = echo(&view.bindings, &view.reach, unbound);
        let others = self.tasks.iter().any(Task::open);
        let n = match self.index_of(&view.task) {
            Some(at) => {
                self.tasks[at].mine = true;
                self.tasks[at].here = true;
                self.tasks[at].number
            }
            None => self.number(view.task.clone(), None, now, true),
        };
        let quiet = self.announce;
        self.announce = false;
        self.update(view, now, conv);
        self.announce = quiet;
        if others {
            self.say(conv, Notice::StartedBeside(n));
        } else {
            self.say(conv, Notice::Submitted(n));
        }
        for notice in echo {
            self.say(conv, notice);
        }
    }

    /// Advances the clock: the elapsed times, and any report or notice waiting
    /// for room. True when a notice was said, [`Book::tasks`] changed or a
    /// waiting report was placed.
    pub fn tick(&mut self, now: u64, conv: &mut Conversation) -> bool {
        let waiting = self.held.len();
        self.place(now, conv);
        let said = self.unsaid.drain(conv);
        let before = core::mem::take(&mut self.lines);
        self.refresh(now);
        said || before != self.lines || waiting != self.held.len()
    }

    /// The login ended: say so once, poll no more, and show no task.
    pub fn signed_out(&mut self, conv: &mut Conversation) {
        if !self.stopped {
            self.say(conv, Notice::SignedOut);
        }
        self.halt();
    }

    /// Polls no more and shows no task, as a sign-out does, saying nothing.
    pub(crate) fn halt(&mut self) {
        if !self.stopped {
            self.lost = self.count_queued(Asked::steering)
                + usize::from(self.flight.as_ref().is_some_and(Asked::steering));
        }
        self.stopped = true;
        self.flight = None;
        self.queue.clear();
        self.lines.clear();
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
        let placed = match &self.plan {
            Plan::Cursor(c) => !c.placed.is_empty(),
            Plan::Named(named) => named.unacknowledged(),
        };
        let unacked = placed && self.connection == Link::Connected;
        if !wait {
            return !unacked;
        }
        let pending = self.tasks.iter().any(|t| t.mine && !t.placed && !t.gone);
        !pending && !unacked && self.held.is_empty()
    }

    /// Asks for the acknowledging collect now rather than at its time.
    pub fn hurry(&mut self) {
        if let Plan::Cursor(c) = &mut self.plan {
            if !c.placed.is_empty() {
                c.collect_soon = true;
            }
        }
    }

    fn say(&mut self, conv: &mut Conversation, notice: Notice) {
        self.unsaid.say(conv, Some(self.who), notice);
    }

    fn refresh(&mut self, now: u64) {
        self.lines.clear();
        if self.stopped {
            return;
        }
        let lines = self.tasks.iter().filter(|t| t.shown()).map(|t| t.line(now));
        self.lines.extend(lines);
    }
}

#[cfg(test)]
impl Book {
    /// Whether task `n` is a session task.
    pub(crate) fn is_here(&self, n: u32) -> bool {
        self.task_index(n).is_some_and(|at| self.tasks[at].here)
    }

    pub(crate) fn number_for(&self, task: &TaskRef) -> Option<u32> {
        self.index_of(task).map(|at| self.tasks[at].number)
    }
}

fn stop_op(task: TaskRef, n: u32) -> (Op, Asked) {
    (Op::Stop { task }, Asked::Stop(n))
}

fn drop_op(task: TaskRef, n: u32) -> (Op, Asked) {
    (Op::Drop { task }, Asked::Drop(n))
}

pub(crate) fn add_copy(add: &str) -> (Zeroizing<String>, Alloc) {
    joined(add.len(), &[add])
}

/// The connection as an answer or a failure leaves it; `None` leaves it as it was.
pub(crate) fn link_of(answer: Result<(), &Failure>) -> Option<Link> {
    match answer {
        Ok(()) | Err(Failure::Refused { .. }) => Some(Link::Connected),
        Err(Failure::Unreachable { .. }) => Some(Link::Unreachable),
        Err(Failure::Unreadable) => Some(Link::Unreadable),
        Err(Failure::Clock) => Some(Link::Clock),
        Err(Failure::NotSent(_)) => None,
    }
}

/// What the person is told when a steering request failed.
pub(crate) fn steer_failure(sent: Sent, e: &Failure) -> Notice {
    if e.unknown() {
        return Notice::OutcomeUnknown(sent);
    }
    let cause = match e {
        Failure::Unreachable { .. } => Cause::Unreachable,
        Failure::Clock => Cause::Clock,
        Failure::NotSent(why) => Cause::Other(why.clone()),
        Failure::Refused { .. } | Failure::Unreadable => return Notice::Refused,
    };
    Notice::NotSent { sent, cause }
}

fn repo(binding: &Binding) -> Repo {
    let Binding::Git(g) = binding;
    Repo {
        server: Untrusted::from(g.server.as_str()),
        base: Untrusted::from(g.base.as_str()),
        change: g.change,
    }
}

/// One notice per binding the kernel sealed, with its effective reach when the
/// view carries one per binding, then one per candidate not bound.
fn echo(bindings: &[Binding], reach: &[ReachSummary], unbound: Vec<Unbound>) -> Vec<Notice> {
    let aligned = reach.len() == bindings.len();
    bindings
        .iter()
        .enumerate()
        .map(|(i, b)| Notice::Bound {
            repo: repo(b),
            reach: reach.get(i).filter(|_| aligned).copied(),
        })
        .chain(unbound.into_iter().map(Notice::NotBound))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_of;
    use crate::store::Body;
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
                book: Book::new(standing, announce),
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
            book: Book::new(Standing::Enrolled, false),
            conv: Conversation::new(3 * 256, 256),
            now: 0,
        };
        let _ = run.op();
        run.answer(reports(vec![report(1, 1, &"a".repeat(720), None)]));
        let _ = run.op();
        run.answer(Ok(Answer::Tasks(vec![])));
        run
    }

    fn placed_in(conv: &mut Conversation) -> Book {
        let mut book = Book::new(Standing::Enrolled, false);
        book.next_op(0, conv).unwrap();
        book.done(reports(vec![report(1, 7, "done", None)]), 0, conv);
        assert!(conv.last().is_some());
        book
    }

    #[test]
    fn a_report_is_not_acknowledged_against_an_empty_store() {
        let mut conv = Conversation::new(1 << 16, 64);
        let book = placed_in(&mut conv);
        assert_eq!(book.ack_upto(&Conversation::new(1 << 16, 64)), None);
    }

    #[test]
    fn a_report_is_not_acknowledged_by_an_entry_seen_in_another_store() {
        let mut conv = Conversation::new(1 << 16, 64);
        let book = placed_in(&mut conv);
        let mut other = Conversation::new(1 << 16, 64);
        let id = other.push_note("unrelated").unwrap();
        other.seen(id, id);
        assert_eq!(book.ack_upto(&other), None);
        conv.seen(conv.first().unwrap(), conv.last().unwrap());
        assert_eq!(book.ack_upto(&conv), Some(7));
    }

    #[test]
    fn a_report_is_not_acknowledged_by_an_entry_dropped_from_another_store() {
        let mut conv = Conversation::new(1 << 16, 64);
        let book = placed_in(&mut conv);
        let mut other = Conversation::new(2 * 64, 64);
        for _ in 0..4 {
            other.push_note(&"a".repeat(64)).unwrap();
        }
        assert!(other.dropped_earlier());
        assert_eq!(book.ack_upto(&other), None);
    }

    #[test]
    fn seeing_an_entry_of_another_store_does_not_acknowledge_a_report() {
        let mut conv = Conversation::new(1 << 16, 64);
        let book = placed_in(&mut conv);
        let mut other = Conversation::new(1 << 16, 64);
        let id = other.push_note("unrelated").unwrap();
        conv.seen(id, id);
        conv.seen(conv.first().unwrap(), id);
        conv.seen(id, conv.last().unwrap());
        assert_eq!(book.ack_upto(&conv), None);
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
        run.answer(Err(Failure::Unreachable { maybe_sent: false }));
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
    fn every_entry_a_book_pushes_is_for_its_agent() {
        let mut run = Run {
            book: Book::new(Standing::Enrolled, false),
            conv: Conversation::new(3 * 256, 256),
            now: 0,
        };
        run.book.who = Who(3);
        let _ = run.op();
        run.answer(reports(vec![
            report(1, 1, "done", None),
            report(2, 2, "gone", Some(TaskClose::Dropped)),
        ]));
        let _ = run.op();
        run.answer(Ok(Answer::Tasks(vec![view(3, 3, TaskState::Working)])));
        run.enter("/add 3 more");
        let _ = run.op();
        run.answer(Ok(Answer::View(view(3, 3, TaskState::Working))));
        run.enter("tidy");
        run.enter(&"m".repeat(800));
        assert_eq!(run.book.notices_waiting(), 0);
        let mut seen = Vec::new();
        let mut id = run.conv.first();
        while let Some(at) = id {
            assert_eq!(run.conv.who(at), Some(Who(3)), "{:?}", run.conv.body(at));
            seen.push(run.conv.body(at).unwrap());
            id = run.conv.next(at);
        }
        assert!(matches!(
            &seen[..],
            [
                Body::Report { .. },
                Body::Closed { .. },
                Body::Request { add_to: Some(_) },
                Body::Notice(Notice::Added(_)),
                Body::Request { add_to: None },
                Body::Notice(Notice::ConversationFull),
            ]
        ));
    }

    #[test]
    fn a_notice_said_later_is_still_for_its_agent() {
        let mut run = full_run();
        run.book.who = Who(3);
        refused(&mut run, "/stop 1");
        assert_eq!(run.book.notices_waiting(), 1);
        run.draw_all();
        run.wait(100);
        assert_eq!(run.book.notices_waiting(), 0);
        let last = run.conv.last().unwrap();
        assert_eq!(run.conv.who(last), Some(Who(3)));
    }

    #[test]
    fn the_add_copy_never_grows() {
        let (copy, at) = add_copy("the logs too \u{1F600}");
        assert_eq!(alloc_of(&copy, copy.capacity()), at);
        assert_eq!(copy.as_str(), "the logs too \u{1F600}");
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
        assert_eq!(run.book.unsaid, [Notice::ConversationFull]);
        run.book.tick(run.now, &mut run.conv);
        assert_eq!(run.book.unsaid, [Notice::ConversationFull]);
        run.draw_all();
        run.book.tick(run.now, &mut run.conv);
        assert!(run.book.unsaid.is_empty());
    }

    #[test]
    fn a_closing_report_stores_none_of_the_agents_text() {
        let run = Run::with(
            Standing::Enrolled,
            false,
            vec![report(1, 1, "sentinel-885-close", Some(TaskClose::Stopped))],
            vec![],
        );
        let last = run.conv.last().unwrap();
        assert_eq!(
            run.conv.body(last),
            Some(Body::Closed {
                task: 1,
                away: true,
                close: TaskClose::Stopped
            })
        );
        assert_eq!(run.conv.text_len(last), 0);
    }

    #[test]
    fn a_signed_out_session_shows_no_tasks_and_help_does_not_bring_them_back() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working), view(2, 2, TaskState::Held)],
        );
        assert_eq!(run.book.tasks().len(), 2);
        assert!(run.book.animating());
        run.book.signed_out(&mut run.conv);
        assert!(run.book.tasks().is_empty());
        run.enter("/help");
        assert!(run.book.tasks().is_empty(), "{:?}", run.book.tasks());
        run.now += COLLECT_IDLE_MS;
        assert!(!run.book.tick(run.now, &mut run.conv));
        assert!(run.book.tasks().is_empty());
        assert!(run.book.held().is_empty());
        assert!(!run.book.animating());
    }

    #[test]
    fn the_task_list_is_read_once_an_answer_gave_all_of_it() {
        let unreachable = || Err(Failure::Unreachable { maybe_sent: false });
        let opening = |list: Result<Answer, Failure>| {
            let mut run = Run {
                book: Book::new(Standing::Enrolled, false),
                conv: Conversation::new(1 << 20, 4096),
                now: 0,
            };
            assert!(matches!(
                run.op(),
                Op::Collect {
                    after: None,
                    task: None
                }
            ));
            run.answer(reports(vec![]));
            assert!(!run.book.list_read());
            assert!(matches!(run.op(), Op::ListAll));
            run.answer(list);
            run
        };

        let mut run = opening(Ok(Answer::Tasks(vec![])));
        assert!(run.book.list_read());
        run.book.signed_out(&mut run.conv);
        assert!(!run.book.list_read());

        let mut run = opening(unreachable());
        assert!(!run.book.list_read());
        assert!(matches!(run.op(), Op::Poll { after: None }));
        run.answer(page(vec![view(1, 1, TaskState::Working)], Some(1)));
        assert!(!run.book.list_read());
        assert!(matches!(run.op(), Op::Poll { after: Some(_) }));
        run.answer(page(vec![], None));
        assert!(run.book.list_read());

        let mut run = opening(unreachable());
        for k in 0..SWEEP_PAGES {
            assert!(matches!(run.op(), Op::Poll { .. }), "{k}");
            run.answer(page(vec![], Some(u64::from(k) + 1)));
        }
        assert!(!run.book.list_read());

        let mut run = opening(unreachable());
        assert!(matches!(run.op(), Op::Poll { after: None }));
        run.answer(unreachable());
        assert!(!run.book.list_read());
        run.submit("one", 1, 5);
        run.now = POLL_EVERY_MS;
        assert!(matches!(run.op(), Op::Poll { after: Some(_) }));
        run.answer(page(vec![view(1, 5, TaskState::Working)], None));
        assert!(!run.book.list_read());
        run.enter("/list");
        assert!(matches!(run.op(), Op::ListAll));
        run.answer(unreachable());
        assert!(!run.book.list_read());
        run.enter("/list");
        assert!(matches!(run.op(), Op::ListAll));
        run.answer(Ok(Answer::Tasks(vec![view(1, 1, TaskState::Held)])));
        assert!(run.book.list_read());
    }

    #[test]
    fn a_held_task_is_not_counted_once_signed_out() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Held), view(2, 2, TaskState::Held)],
        );
        assert_eq!(run.book.held(), [1, 2]);
        run.book.signed_out(&mut run.conv);
        assert!(run.book.held().is_empty(), "{:?}", run.book.held());
        run.book.signed_out(&mut run.conv);
        assert!(run.book.held().is_empty());
    }

    #[test]
    fn the_book_says_seen_to_nothing() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![
                report(1, 1, "done", None),
                report(2, 2, "gone", Some(TaskClose::Dropped)),
            ],
            vec![view(3, 3, TaskState::Working)],
        );
        for _ in 0..3 {
            run.now += COLLECT_IDLE_MS;
            run.book.tick(run.now, &mut run.conv);
            while let Some(op) = run.book.next_op(run.now, &run.conv) {
                match op {
                    Op::Collect { after, task: None } => {
                        assert!(after.is_none(), "{after:?}");
                        run.answer(reports(vec![]));
                    }
                    Op::Poll { .. } => run.answer(page(vec![view(3, 3, TaskState::Working)], None)),
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
        let mut entry = run.conv.first();
        let mut entries = 0;
        while let Some(id) = entry {
            assert_eq!(run.conv.is_seen(id), Some(false), "{id:?}");
            entries += 1;
            entry = run.conv.next(id);
        }
        assert!(entries >= 2);
        run.now += COLLECT_IDLE_MS;
        assert!(matches!(
            run.op(),
            Op::Collect {
                after: None,
                task: None
            }
        ));
    }

    struct Raw(String);

    impl crate::Escaper for Raw {
        fn raw(&mut self, piece: &str) -> crate::Flow {
            self.0.push_str(piece);
            crate::Flow::More
        }
    }

    fn last_entry(conv: &Conversation) -> (Option<Body>, String) {
        let last = conv.last().unwrap();
        let mut text = Raw(String::new());
        conv.read(last, 0, &mut text);
        (conv.body(last), text.0)
    }

    fn act(run: &mut Run, action: Action) {
        assert_eq!(run.book.act(action, run.now, &mut run.conv), Entered::Stay);
    }

    fn typed(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.into())
    }

    #[test]
    fn a_typed_submit_that_starts_with_a_slash_is_a_request_not_a_command() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working)],
        );
        act(
            &mut run,
            Action::Submit {
                text: typed("/stop 1"),
            },
        );
        assert_eq!(
            last_entry(&run.conv),
            (Some(Body::Request { add_to: None }), "/stop 1".into())
        );
        assert!(matches!(run.op(), Op::Submit { text } if text.expose() == "/stop 1"));
        assert_eq!(run.book.queued(), 0);
    }

    #[test]
    fn a_typed_add_shows_only_its_words_and_names_its_task() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![
                view(1, 1, TaskState::Working),
                view(2, 2, TaskState::Working),
            ],
        );
        act(
            &mut run,
            Action::Add {
                task: Some(1),
                text: typed("the logs too"),
            },
        );
        assert_eq!(
            last_entry(&run.conv),
            (
                Some(Body::Request { add_to: Some(1) }),
                "the logs too".into()
            )
        );
        match run.op() {
            Op::Add { task: to, text, .. } => {
                assert_eq!(to, task(1));
                assert_eq!(text.expose(), "the logs too");
            }
            other => panic!("expected an add, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_typed_text_is_ignored() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working)],
        );
        let last = run.conv.last();
        for text in ["", " \t\n"] {
            act(&mut run, Action::Submit { text: typed(text) });
            act(
                &mut run,
                Action::Add {
                    task: Some(1),
                    text: typed(text),
                },
            );
        }
        assert_eq!(run.conv.last(), last);
        assert_eq!(run.book.queued(), 0);
        assert_eq!(run.book.not_taken(), 0);
    }

    #[test]
    fn each_typed_action_queues_its_verb_for_the_task_it_names() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![
                view(1, 1, TaskState::Working),
                view(2, 2, TaskState::Working),
            ],
        );
        act(&mut run, Action::Stop { task: Some(1) });
        assert!(matches!(run.op(), Op::Stop { task: t } if t == task(1)));
        run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
        act(&mut run, Action::Drop { task: None });
        assert!(matches!(run.op(), Op::Drop { task: t } if t == task(2)));
        run.answer(Ok(Answer::View(view(2, 2, TaskState::Working))));
        act(&mut run, Action::Status { task: Some(1) });
        assert!(matches!(run.op(), Op::Status { task: t } if t == task(1)));
        run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
        act(&mut run, Action::StopAll);
        assert!(matches!(run.op(), Op::StopAll));
        run.answer(Ok(Answer::StoppedAll(maknae_proto::StoppedAllView {
            stopped: 0,
            dropped: 0,
            aborted: 0,
            applied: true,
        })));
        act(&mut run, Action::List);
        assert!(matches!(run.op(), Op::ListAll));
        run.answer(Ok(Answer::Tasks(vec![])));
        act(&mut run, Action::Status { task: None });
        assert_eq!(run.book.queued(), 0);
        assert_eq!(run.book.not_taken(), 0);
    }

    #[test]
    fn a_typed_action_after_sign_out_is_not_sent_and_only_steering_is_counted() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working)],
        );
        run.book.signed_out(&mut run.conv);
        let steering = [
            Action::Submit { text: typed("x") },
            Action::Add {
                task: Some(1),
                text: typed("x"),
            },
            Action::Stop { task: Some(1) },
            Action::StopAll,
            Action::Drop { task: None },
        ];
        for action in steering {
            act(&mut run, action);
        }
        assert_eq!(run.book.not_taken(), 5);
        act(&mut run, Action::Status { task: Some(1) });
        act(&mut run, Action::List);
        assert_eq!(run.book.not_taken(), 5);
        assert_eq!(
            last_entry(&run.conv),
            (Some(Body::Notice(Notice::SignedOutNotSent)), String::new())
        );
        assert!(run.book.next_op(run.now, &run.conv).is_none());
        assert_eq!(run.book.queued(), 0);
    }

    #[test]
    fn a_typed_action_after_a_refused_leave_asks_again() {
        let mut run = Run::new(Standing::Enrolled);
        act(&mut run, Action::Submit { text: typed("one") });
        assert_eq!(run.book.leave(&mut run.conv), Entered::Stay);
        act(&mut run, Action::List);
        assert_eq!(run.book.leave(&mut run.conv), Entered::Stay);
        assert_eq!(run.book.leave(&mut run.conv), Entered::Leave);
    }

    #[test]
    fn a_tick_is_true_once_a_shown_tasks_line_changes() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working)],
        );
        assert!(!run.book.tick(100, &mut run.conv));
        assert!(run.book.tick(1000, &mut run.conv));
        assert_eq!(run.book.tasks()[0].elapsed_secs, 1);
    }

    #[test]
    fn a_waiting_report_that_finds_room_makes_a_tick_true() {
        let mut run = Run {
            book: Book::new(Standing::Enrolled, false),
            conv: Conversation::new(2 * 64, 64),
            now: 0,
        };
        let _ = run.op();
        run.answer(reports(vec![
            report(1, 1, &"a".repeat(100), None),
            report(2, 2, &"b".repeat(40), None),
        ]));
        let _ = run.op();
        run.answer(Ok(Answer::Tasks(vec![])));
        assert_eq!(run.book.reports_waiting(), 1);
        assert!(!run.book.tick(run.now, &mut run.conv));
        run.draw_all();
        assert!(run.book.tick(run.now, &mut run.conv));
        assert_eq!(run.book.reports_waiting(), 0);
        assert_eq!(run.book.notices_waiting(), 0);
        assert!(run.book.tasks().is_empty());
    }

    #[test]
    fn a_reach_list_not_as_long_as_the_bindings_attaches_no_reach() {
        let binding = |base: &str| {
            Binding::Git(maknae_proto::GitBinding {
                server: "github.com".into(),
                base: base.into(),
                head: None,
                change: None,
            })
        };
        let reach = ReachSummary::try_from((0b00011, None)).unwrap();
        let bindings = [binding("o/r"), binding("o/s"), binding("o/t")];
        let notices = echo(&bindings, &[reach, reach], vec![]);
        assert_eq!(notices.len(), 3);
        for notice in &notices {
            assert!(
                matches!(notice, Notice::Bound { reach: None, .. }),
                "{notice:?}"
            );
        }
        let aligned = echo(&bindings[..2], &[reach, reach], vec![]);
        assert!(matches!(
            &aligned[..],
            [
                Notice::Bound { reach: Some(_), .. },
                Notice::Bound { reach: Some(_), .. }
            ]
        ));
    }

    #[test]
    fn a_steering_request_of_unknown_outcome_is_said_and_never_sent_again() {
        let steering = [
            ("tidy", Sent::Submit),
            ("/add 1 more", Sent::Add(1)),
            ("/stop 1", Sent::Stop(1)),
            ("/drop 1", Sent::Drop(1)),
            ("/stop all", Sent::StopAll),
        ];
        for (line, sent) in steering {
            let mut run = Run::with(
                Standing::Enrolled,
                false,
                vec![],
                vec![view(1, 1, TaskState::Working)],
            );
            run.enter(line);
            let first = run.op();
            assert!(
                matches!(
                    first,
                    Op::Submit { .. }
                        | Op::Add { .. }
                        | Op::Stop { .. }
                        | Op::Drop { .. }
                        | Op::StopAll
                ),
                "{line}: {first:?}"
            );
            run.answer(Err(REFUSED));
            let last = run.conv.last().unwrap();
            assert_eq!(
                run.conv.body(last),
                Some(Body::Notice(Notice::OutcomeUnknown(sent))),
                "{line}"
            );
            for _ in 0..4 {
                run.now += COLLECT_IDLE_MS;
                while let Some(op) = run.book.next_op(run.now, &run.conv) {
                    match op {
                        Op::Poll { .. } => {
                            run.answer(page(vec![view(1, 1, TaskState::Working)], None))
                        }
                        Op::Collect { .. } => run.answer(reports(vec![])),
                        Op::ListAll => {
                            run.answer(Ok(Answer::Tasks(vec![view(1, 1, TaskState::Working)])))
                        }
                        other => panic!("{line}: {other:?} was handed out again"),
                    }
                }
            }
            assert_eq!(run.book.not_taken(), 1, "{line}");
        }
    }

    #[test]
    fn only_a_submit_of_unknown_outcome_adopts_the_task_a_poll_finds() {
        for (line, adopted) in [
            ("tidy", true),
            ("/add 1 more", false),
            ("/stop 1", false),
            ("/drop 1", false),
            ("/stop all", false),
        ] {
            let mut run = Run::with(
                Standing::Enrolled,
                false,
                vec![],
                vec![view(1, 1, TaskState::Working)],
            );
            run.enter(line);
            let _ = run.op();
            run.answer(Err(REFUSED));
            match run.op() {
                Op::Poll { .. } => run.answer(page(
                    vec![
                        view(1, 1, TaskState::Working),
                        view(2, 2, TaskState::Working),
                    ],
                    None,
                )),
                other => panic!("{line}: expected a re-read, got {other:?}"),
            }
            assert_eq!(run.book.tasks.len(), 2, "{line}");
            assert_eq!(run.book.tasks[1].mine, adopted, "{line}");
        }
    }

    #[test]
    fn the_cursor_plan_collects_every_five_seconds_while_idle() {
        let mut run = Run::new(Standing::Enrolled);
        let mut collects = 0;
        while run.now < 60_000 {
            run.now += 100;
            let mut ops = 0;
            while let Some(op) = run.book.next_op(run.now, &run.conv) {
                ops += 1;
                assert!(ops < 10, "no end to the ops at {}", run.now);
                match op {
                    Op::Collect { .. } => {
                        collects += 1;
                        run.answer(reports(vec![]));
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        assert_eq!(collects, 12);
    }

    #[test]
    fn a_line_mode_book_is_settled_once_what_it_placed_was_acknowledged() {
        let mut run = Run::new(Standing::Enrolled);
        assert!(run.book.settled(false), "connected with nothing placed");
        run.submit("one", 1, 1);
        assert!(!run.book.settled(true), "its task has not reported");
        run.now = COLLECT_OPEN_MS;
        assert!(matches!(run.op(), Op::Collect { after: None, .. }));
        run.answer(reports(vec![report(1, 4, "done", None)]));
        assert!(!run.book.settled(false), "placed, not acknowledged");
        run.draw_all();
        run.book.hurry();
        assert!(matches!(run.op(), Op::Collect { after: Some(_), .. }));
        run.answer(reports(vec![]));
        assert!(run.book.settled(false));
        assert!(run.book.settled(true));
    }

    fn aimed_at(op: &Op) -> Option<TaskRef> {
        match op {
            Op::Stop { task } | Op::Drop { task } | Op::Add { task, .. } => Some(task.clone()),
            _ => None,
        }
    }

    #[test]
    fn a_command_without_a_number_waits_until_the_last_request_has_one() {
        for (line, numbered) in [
            ("/stop", "/stop 1"),
            ("/drop", "/drop 1"),
            ("/add more", "/add 1 more"),
        ] {
            let mut run = Run::with(
                Standing::Enrolled,
                false,
                vec![],
                vec![view(5, 5, TaskState::Working)],
            );
            let refused = |run: &mut Run, why: &str| {
                let before = run.book.not_taken();
                let queued = run.book.queued();
                run.enter(line);
                assert_eq!(run.book.queued(), queued, "{line} {why}: no op");
                assert_eq!(run.book.not_taken(), before + 1, "{line} {why}");
                assert_eq!(
                    last_entry(&run.conv).0,
                    Some(Body::Notice(Notice::NoNumberYet)),
                    "{line} {why}"
                );
            };
            run.enter("tidy");
            refused(&mut run, "queued");
            assert!(matches!(run.op(), Op::Submit { .. }));
            refused(&mut run, "in flight");
            run.enter(numbered);
            assert_eq!(run.book.queued(), 1, "{numbered}: at once");
            run.answer(Ok(Answer::Submitted(view(6, 6, TaskState::Queued), vec![])));
            assert_eq!(aimed_at(&run.op()), Some(task(5)), "{numbered}");
            run.answer(Ok(Answer::View(view(5, 5, TaskState::Working))));
            run.enter(line);
            assert_eq!(aimed_at(&run.op()), Some(task(6)), "{line}: the new task");
            run.answer(Ok(Answer::View(view(6, 6, TaskState::Working))));

            run.enter("again");
            assert!(matches!(run.op(), Op::Submit { .. }));
            run.answer(Err(REFUSED));
            refused(&mut run, "of unknown outcome");
            let Op::Poll { .. } = run.op() else {
                panic!("{line}: no re-read");
            };
            run.answer(page(
                vec![
                    view(5, 5, TaskState::Working),
                    view(6, 6, TaskState::Working),
                    view(7, 7, TaskState::Working),
                ],
                None,
            ));
            run.enter(line);
            assert_eq!(aimed_at(&run.op()), Some(task(7)), "{line}: settled");
        }
    }

    #[test]
    fn only_the_re_read_after_a_lost_submit_adopts_what_it_finds() {
        let mut run = Run::with(
            Standing::Enrolled,
            false,
            vec![],
            vec![view(1, 1, TaskState::Working)],
        );
        run.enter("tidy");
        let _ = run.op();
        run.answer(Err(REFUSED));
        assert!(matches!(run.op(), Op::Poll { .. }));
        run.answer(page(
            vec![
                view(1, 1, TaskState::Working),
                view(2, 2, TaskState::Working),
            ],
            None,
        ));
        assert!(run.book.tasks[1].mine);
        run.now += POLL_EVERY_MS;
        assert!(matches!(run.op(), Op::Poll { .. }));
        run.answer(page(
            vec![
                view(1, 1, TaskState::Working),
                view(2, 2, TaskState::Working),
                view(3, 3, TaskState::Working),
            ],
            None,
        ));
        assert!(!run.book.tasks[2].mine, "a task found later is not adopted");
    }
}
