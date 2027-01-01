use crate::book::unsaid::Unsaid;
use crate::book::{
    add_copy, link_of, steer_failure, Action, Answer, Book, Failure, Link, Numbers, Op, Standing,
};
use crate::command::{parse_desk, Parsed, Typed};
use crate::notice::{Command, Notice, Sent, TaskLine};
use crate::store::{Conversation, Who};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::ops::Range;
use maknae_proto::{AgentEntry, BoardUnseen, TaskState};
use zeroize::Zeroizing;

/// The most agents a session lists; past it the list counts as incomplete.
pub const AGENTS_MAX: usize = 1024;
/// The agent list is read again this long after its last answer.
pub const ROSTER_EVERY_MS: u64 = 5_000;
/// While the kernel cannot be reached, the agent list is retried this long after its last answer.
pub const ROSTER_RETRY_MS: u64 = 1_000;
/// The least time between two polls, whichever agents they are for.
pub const POLL_GAP_MS: u64 = 200;

/// What the header counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Counts {
    /// The enrolled agents; `None` while the last list was incomplete.
    pub agents: Option<u32>,
    /// Open tasks with every agent; `None` until every listed agent's tasks were read.
    pub open: Option<u32>,
    pub held: u32,
    /// Reports waiting behind `/inbox`.
    pub inbox: u32,
    /// Reports read and waiting for room in the conversation.
    pub room: u32,
    /// A notice waits for room in the conversation.
    pub notices: bool,
    /// The counts are as last known: the link is down or the last agent list failed.
    pub stale: bool,
    /// The last agent list was complete, is not stale, and gave no agent a report waiting.
    pub nothing_waiting: bool,
}

/// One open task, and the agent it is with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TaskRow {
    pub who: Who,
    pub line: TaskLine,
}

/// One agent as the session knows it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgentRow {
    pub who: Who,
    /// `None` while the kernel could not decide it.
    pub standing: Option<Standing>,
    /// On the last complete agent list.
    pub listed: bool,
    /// The agent has board posts the person has not seen.
    pub board: bool,
    /// Its open tasks; `None` until its tasks were read.
    pub open: Option<u32>,
    /// Its reports waiting behind `/inbox`.
    pub waiting: u32,
}

/// One verb for the caller to send.
#[derive(Debug)]
pub enum Call {
    /// `Op` to the agent at `Who`.
    Agent(Who, Op),
    /// All of the person's own work, with every agent.
    StopAll,
    /// The agents the person may task.
    Agents,
}

/// What a typed line leaves the front end to do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Went {
    Stay,
    Leave,
    /// Open the task list.
    Tasks,
    /// Open the agent list.
    Agents,
    /// Open the palette list.
    Themes,
    /// Wear the palette of this name.
    Theme(&'static str),
}

/// Where Enter would send the line as it stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Aim {
    /// It needs an addressed agent and none is.
    Nobody,
    To(Who),
    /// It names no listed agent, or a task number no agent owns.
    Unknown,
    /// `/stop all`: every agent.
    All,
    /// It gives no agent anything.
    Command,
}

/// One typed request waiting to be sent, in the order typed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    Agent(Who),
    StopAll,
    Inbox,
}

/// The call in flight.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flight {
    Typed(Turn),
    /// An agent's own background verb.
    Due(Who),
    /// The agent list, read by the desk on its own.
    Roster,
}

struct Row {
    book: Book,
    listed: bool,
    undecided: bool,
    /// Reports at the kernel that wait behind `/inbox`.
    behind: u32,
    /// The reports the last agent list gave the agent, this session's own among them.
    waiting: u32,
    board: bool,
}

/// A session over every agent the person may task: one [`Book`] per agent,
/// who is addressed, and the order typed requests go out in. Sends nothing
/// itself: the caller takes each [`Call`] from [`Desk::next_op`] and hands
/// its answer to [`Desk::done`].
pub struct Desk {
    names: Vec<String>,
    rows: Vec<Row>,
    complete: bool,
    addressed: Option<Who>,
    turns: VecDeque<Turn>,
    flight: Option<Flight>,
    unsaid: Unsaid,
    warned: bool,
    not_taken: usize,
    numbers: Numbers,
    link: Link,
    stale: bool,
    roster_at: u64,
    roster_soon: bool,
    ring_from: usize,
    poll_from: usize,
    polled_at: Option<u64>,
    board: BoardUnseen,
    stopped: bool,
    lost: usize,
    /// Every answer to an `/inbox`, in order.
    #[cfg(test)]
    answers: Vec<Notice>,
}

impl core::fmt::Debug for Desk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Desk")
            .field("agents", &self.rows.len())
            .field("turns", &self.turns.len())
            .field("in_flight", &self.flight.is_some())
            .finish()
    }
}

impl Desk {
    /// The agent list as read, `undecided` entries it left out, and the agent
    /// to address, if it is on the list.
    pub fn new(entries: &[AgentEntry], undecided: u32, address: Option<&str>) -> Desk {
        let mut desk = Desk {
            names: Vec::new(),
            rows: Vec::new(),
            complete: false,
            addressed: None,
            turns: VecDeque::new(),
            flight: None,
            unsaid: Unsaid::new(),
            warned: false,
            not_taken: 0,
            numbers: Numbers::default(),
            link: Link::Connected,
            stale: false,
            roster_at: 0,
            roster_soon: false,
            ring_from: 0,
            poll_from: 0,
            polled_at: None,
            board: BoardUnseen::Exact(0),
            stopped: false,
            lost: 0,
            #[cfg(test)]
            answers: Vec::new(),
        };
        desk.update(entries, undecided);
        desk.addressed = address.and_then(|name| desk.find(name));
        desk
    }

    /// Every agent's name, by [`Who`]; the list only ever grows.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    pub fn addressed(&self) -> Option<Who> {
        self.addressed
    }

    /// Where [`Desk::enter`] would send `line`.
    pub fn aim(&self, line: &str) -> Aim {
        self.target(&parse_desk(line), line)
    }

    /// Where `typed`, parsed from `line`, goes: what the pill shows and what
    /// Enter acts on.
    fn target(&self, typed: &Typed, line: &str) -> Aim {
        match typed {
            Typed::Line(Parsed::Request | Parsed::Empty | Parsed::List) => self.address(),
            Typed::At { name, .. } => self.find(&line[name.clone()]).map_or(Aim::Unknown, Aim::To),
            Typed::Usage(Command::At) => Aim::Unknown,
            Typed::Line(
                Parsed::Add { number, .. } | Parsed::Stop(number) | Parsed::Drop(number),
            ) => self.task_or_address(*number),
            Typed::Line(Parsed::Status(Some(n))) => self.task_or_address(Some(*n)),
            Typed::Line(Parsed::StopAll) => Aim::All,
            Typed::Line(
                Parsed::Status(None)
                | Parsed::Bye
                | Parsed::Help
                | Parsed::Unknown
                | Parsed::Usage(_),
            )
            | Typed::Tasks
            | Typed::Inbox
            | Typed::Agents
            | Typed::Themes
            | Typed::Theme(_)
            | Typed::Usage(_) => Aim::Command,
        }
    }

    fn address(&self) -> Aim {
        self.addressed.map_or(Aim::Nobody, Aim::To)
    }

    /// The owner of task `number`, or with none the addressed agent.
    fn task_or_address(&self, number: Option<u32>) -> Aim {
        let Some(n) = number else {
            return self.address();
        };
        self.rows
            .iter()
            .zip(0u16..)
            .find(|(row, _)| row.book.has(n))
            .map_or(Aim::Unknown, |(_, who)| Aim::To(Who(who)))
    }

    /// What Tab adds to `@` and the start of a listed agent's name: the rest
    /// and a space when one agent matches, else what every match shares.
    pub fn complete(&self, line: &str) -> Option<String> {
        let typed = line.strip_prefix('@')?;
        if typed.contains(char::is_whitespace) {
            return None;
        }
        let mut found = self
            .names
            .iter()
            .zip(&self.rows)
            .filter(|(name, row)| row.listed && name.starts_with(typed))
            .map(|(name, _)| name.as_str());
        let first = found.next()?;
        let mut shared = first;
        let mut several = false;
        for name in found {
            several = true;
            shared = &shared[..common(shared, name)];
        }
        let rest = &shared[typed.len()..];
        if several {
            return (!rest.is_empty()).then(|| rest.into());
        }
        let mut added = String::with_capacity(rest.len() + 1);
        added.push_str(rest);
        added.push(' ');
        Some(added)
    }

    /// An entered line: a request, an address, a command, or nothing.
    pub fn enter(&mut self, line: Zeroizing<String>, now: u64, conv: &mut Conversation) -> Went {
        let typed = parse_desk(&line);
        if typed != Typed::Line(Parsed::Bye) {
            self.warned = false;
        }
        if self.stopped
            && !matches!(
                typed,
                Typed::Themes
                    | Typed::Theme(_)
                    | Typed::Line(Parsed::Empty | Parsed::Bye | Parsed::Help)
            )
        {
            let steering = matches!(
                typed,
                Typed::Line(
                    Parsed::Request
                        | Parsed::Add { .. }
                        | Parsed::Stop(_)
                        | Parsed::StopAll
                        | Parsed::Drop(_)
                ) | Typed::At { text: Some(_), .. }
            );
            if steering {
                self.not_taken += 1;
            }
            self.say(conv, None, Notice::SignedOutNotSent);
            return Went::Stay;
        }
        let aim = self.target(&typed, &line);
        match typed {
            Typed::Line(Parsed::Request) => match aim {
                Aim::To(who) => self.submit(who, line, now, conv),
                _ => self.refuse(conv, Notice::NobodyAddressed(None)),
            },
            Typed::At { text, .. } => match (aim, text) {
                (Aim::To(who), None) => {
                    self.addressed = Some(who);
                    self.say(conv, Some(who), Notice::Addressing);
                }
                (Aim::To(who), Some(text)) => {
                    if self.taskable(who, conv) {
                        let (copy, _) = add_copy(&line[text]);
                        self.act(who, Action::Submit { text: copy }, now, conv);
                    }
                }
                (_, text) => {
                    let why = match self.complete {
                        true => Notice::NotAnAgent,
                        false => Notice::ListIncomplete,
                    };
                    match text {
                        Some(_) => self.refuse(conv, why),
                        None => self.say(conv, None, why),
                    }
                }
            },
            Typed::Line(Parsed::Add { number, text }) => {
                if let Some(who) = self.owner(aim, number, Command::Add, conv) {
                    let text = narrowed(line, text);
                    self.act(who, Action::Add { task: number, text }, now, conv);
                }
            }
            Typed::Line(Parsed::Stop(task)) => {
                if let Some(who) = self.owner(aim, task, Command::Stop, conv) {
                    self.act(who, Action::Stop { task }, now, conv);
                }
            }
            Typed::Line(Parsed::Drop(task)) => {
                if let Some(who) = self.owner(aim, task, Command::Drop, conv) {
                    self.act(who, Action::Drop { task }, now, conv);
                }
            }
            Typed::Line(Parsed::Status(None)) => self.status(now, conv),
            Typed::Line(Parsed::Status(Some(n))) => {
                if let Some(who) = self.owner(aim, Some(n), Command::Status, conv) {
                    self.act(who, Action::Status { task: Some(n) }, now, conv);
                }
            }
            Typed::Line(Parsed::List) => {
                if let Some(who) = self.owner(aim, None, Command::List, conv) {
                    self.act(who, Action::List, now, conv);
                }
            }
            Typed::Line(Parsed::StopAll) => {
                for row in &mut self.rows {
                    row.book.stopping_all();
                }
                self.turns.push_back(Turn::StopAll);
            }
            Typed::Tasks => {
                for row in self.rows.iter_mut().filter(|row| row.listed) {
                    row.book.relist();
                }
                return Went::Tasks;
            }
            Typed::Agents => {
                self.roster_soon = true;
                return Went::Agents;
            }
            Typed::Themes => return Went::Themes,
            Typed::Theme(at) => match crate::ui::find(&line[at]) {
                Some((name, _)) => {
                    self.say(conv, None, Notice::Wearing(name));
                    return Went::Theme(name);
                }
                None => self.say(conv, None, Notice::UnknownPalette),
            },
            Typed::Inbox => self.turns.push_back(Turn::Inbox),
            Typed::Line(Parsed::Bye) => return self.leave(conv),
            Typed::Line(Parsed::Help) => self.say(conv, None, Notice::Help),
            Typed::Line(Parsed::Unknown) => self.say(conv, None, Notice::UnknownCommand),
            Typed::Usage(command) | Typed::Line(Parsed::Usage(command)) => {
                self.say(conv, None, Notice::Usage(command));
            }
            Typed::Line(Parsed::Empty) => {}
        }
        Went::Stay
    }

    /// The person asked to leave. While requests are unanswered the first ask
    /// is refused with a notice and the next one leaves.
    pub fn leave(&mut self, conv: &mut Conversation) -> Went {
        let flying = match self.flight {
            Some(Flight::Typed(turn)) => Some(turn),
            _ => None,
        };
        let own = self
            .turns
            .iter()
            .chain(&flying)
            .filter(|turn| !matches!(turn, Turn::Agent(_)))
            .count();
        let n = own
            + self
                .rows
                .iter()
                .map(|row| row.book.unanswered())
                .sum::<usize>();
        if n == 0 || self.warned {
            return Went::Leave;
        }
        self.warned = true;
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        self.say(conv, None, Notice::Unanswered(n));
        Went::Stay
    }

    /// The next verb to send, or `None` while one is in flight or none is due:
    /// typed requests in the order typed, then the background work in a ring
    /// over the agent list and every agent, starting after the one served last.
    pub fn next_op(&mut self, now: u64, conv: &Conversation) -> Option<Call> {
        if self.flight.is_some() {
            return None;
        }
        while let Some(turn) = self.turns.pop_front() {
            let call = match turn {
                Turn::Agent(who) => match self.row(who).book.next_typed() {
                    Some(op) => Call::Agent(who, op),
                    None => continue,
                },
                Turn::StopAll => Call::StopAll,
                Turn::Inbox => Call::Agents,
            };
            self.flight = Some(Flight::Typed(turn));
            return Some(call);
        }
        if self.stopped {
            return None;
        }
        if self.link != Link::Connected {
            return (now >= self.roster_at + ROSTER_RETRY_MS).then(|| self.roster());
        }
        let reads = self.rows.iter().all(|row| row.book.reports_waiting() == 0);
        let ring = self.rows.len() + 1;
        for step in 0..ring {
            let at = (self.ring_from + step) % ring;
            let call = match at.checked_sub(1) {
                None => (self.roster_soon || now >= self.roster_at + ROSTER_EVERY_MS)
                    .then(|| self.roster()),
                Some(book) => self.due(book, now, conv, reads, false),
            };
            if call.is_some() {
                self.ring_from = at + 1;
                return call;
            }
        }
        if self.polled_at.is_some_and(|at| now < at + POLL_GAP_MS) {
            return None;
        }
        let books = self.rows.len();
        for step in 0..books {
            let book = (self.poll_from + step) % books;
            if let Some(call) = self.due(book, now, conv, reads, true) {
                self.poll_from = book + 1;
                self.ring_from = book + 2;
                self.polled_at = Some(now);
                return Some(call);
            }
        }
        None
    }

    fn roster(&mut self) -> Call {
        self.roster_soon = false;
        self.flight = Some(Flight::Roster);
        Call::Agents
    }

    /// The background verb `book`'s agent has due, taken into flight.
    fn due(
        &mut self,
        book: usize,
        now: u64,
        conv: &Conversation,
        reads: bool,
        polls: bool,
    ) -> Option<Call> {
        let who = Who(u16::try_from(book).ok()?);
        let op = self.rows[book].book.next_due(now, conv, reads, polls)?;
        self.flight = Some(Flight::Due(who));
        Some(Call::Agent(who, op))
    }

    /// The answer to the call [`Desk::next_op`] last gave.
    pub fn done(&mut self, answer: Result<Answer, Failure>, now: u64, conv: &mut Conversation) {
        match self.flight.take() {
            Some(Flight::Typed(Turn::Agent(who)) | Flight::Due(who)) => {
                self.book_done(who, answer, now, conv)
            }
            Some(Flight::Typed(Turn::StopAll)) => self.stopped_all(answer, conv),
            Some(Flight::Typed(Turn::Inbox)) => match self.agents_read(answer, now) {
                Ok(lost) => {
                    self.lost_address(lost, conv);
                    self.open_inbox(conv);
                }
                Err(Some(e)) => self.answer(conv, Notice::ReadFailed(e)),
                Err(None) => self.answer(conv, Notice::UnexpectedAnswer),
            },
            Some(Flight::Roster) => {
                if let Ok(lost) = self.agents_read(answer, now) {
                    self.lost_address(lost, conv);
                }
            }
            None => {}
        }
    }

    /// An agent's answer: its book reads it, and the link, the reports behind
    /// `/inbox` and whether the agent list is due now follow from it.
    fn book_done(
        &mut self,
        who: Who,
        answer: Result<Answer, Failure>,
        now: u64,
        conv: &mut Conversation,
    ) {
        let failed = answer.as_ref().err().map(|e| link_of(Err(e)));
        let row = self.row(who);
        let reported = row.book.reported();
        row.book.done(answer, now, conv);
        if let Some((fresh, more)) = row.book.take_inbox_page() {
            row.behind = match more {
                true => row.behind.saturating_sub(fresh).max(1),
                false => 0,
            };
        }
        let learned = row.book.reported() > reported;
        let answered = row.book.link();
        self.roster_soon |= learned;
        self.link = match failed {
            None => answered,
            Some(link) => link.unwrap_or(self.link),
        };
    }

    /// An agent list read: the rows follow it, or the counts are stale. Ok
    /// with the agent that left the address, if any.
    fn agents_read(
        &mut self,
        answer: Result<Answer, Failure>,
        now: u64,
    ) -> Result<Option<Who>, Option<Failure>> {
        self.roster_at = now;
        self.link = link_of(answer.as_ref().map(|_| ())).unwrap_or(self.link);
        self.stale = true;
        match answer {
            Ok(Answer::Agents { entries, undecided }) => {
                self.stale = false;
                Ok(self.update(&entries, undecided))
            }
            Ok(_) => {
                self.link = Link::Unreadable;
                Err(None)
            }
            Err(e) => Err(Some(e)),
        }
    }

    /// Reads an agent list into the rows: a new name gets a row at the end, and
    /// a name a complete list no longer holds is no longer listed. The agent
    /// that was addressed and is no longer listed.
    fn update(&mut self, entries: &[AgentEntry], undecided: u32) -> Option<Who> {
        let mut complete = undecided == 0 && entries.len() <= AGENTS_MAX;
        let mut on = alloc::vec![false; self.rows.len()];
        for row in &mut self.rows {
            row.behind = 0;
            row.waiting = 0;
        }
        for entry in entries.iter().take(AGENTS_MAX) {
            let standing = Standing::of(entry.standing);
            complete &= standing.is_some();
            let at = match self.names.iter().position(|name| *name == entry.agent) {
                Some(at) => at,
                None if self.rows.len() < AGENTS_MAX => {
                    let who = Who(u16::try_from(self.rows.len()).ok()?);
                    self.names.push(entry.agent.clone());
                    self.rows.push(Row {
                        book: Book::named(Standing::Enrolled, who, self.numbers.clone()),
                        listed: false,
                        undecided: false,
                        behind: 0,
                        waiting: 0,
                        board: false,
                    });
                    on.push(false);
                    self.rows.len() - 1
                }
                None => {
                    complete = false;
                    continue;
                }
            };
            on[at] = true;
            let row = &mut self.rows[at];
            row.listed = true;
            row.undecided = standing.is_none();
            row.book
                .set_standing(standing.unwrap_or(Standing::Enrolled));
            row.behind = entry.waiting.saturating_sub(row.book.owed());
            row.waiting = entry.waiting;
            row.board = entry.board;
        }
        self.complete = complete;
        if !complete {
            return None;
        }
        let mut left = None;
        for ((row, on), who) in self.rows.iter_mut().zip(on).zip(0u16..) {
            if !on && row.listed {
                row.listed = false;
                row.board = false;
                if self.addressed == Some(Who(who)) {
                    left = Some(Who(who));
                }
            }
        }
        if left.is_some() {
            self.addressed = None;
        }
        left
    }

    fn lost_address(&mut self, left: Option<Who>, conv: &mut Conversation) {
        if let Some(who) = left {
            self.say(conv, Some(who), Notice::NoLongerListed);
        }
    }

    /// The answer to `/inbox`, from the agent list it read: every listed agent
    /// the list gave a report reads its inbox, and nothing is claimed later.
    fn open_inbox(&mut self, conv: &mut Conversation) {
        let mut waiting = 0u32;
        for row in self
            .rows
            .iter_mut()
            .filter(|row| row.listed && row.waiting > 0)
        {
            row.book.inbox();
            waiting = waiting.saturating_add(row.waiting);
        }
        if !self.complete {
            self.answer(conv, Notice::InboxIncomplete);
        }
        if waiting > 0 {
            self.answer(conv, Notice::InboxReading(waiting));
        } else if self.complete {
            self.answer(conv, Notice::NoReports);
        }
        if self.board != BoardUnseen::Exact(0) {
            self.say(conv, None, Notice::BoardUnseen(self.board));
        }
    }

    /// The person's board has `unseen` posts not yet seen; none is not said.
    pub fn unseen(&mut self, unseen: BoardUnseen, conv: &mut Conversation) {
        self.board = unseen;
        if unseen != BoardUnseen::Exact(0) {
            self.say(conv, None, Notice::BoardUnseen(unseen));
        }
    }

    pub fn in_flight(&self) -> bool {
        self.flight.is_some()
    }

    /// Advances the clock: notices and reports waiting for room, the desk's
    /// first, then each agent's in list order. True when the screen changed.
    pub fn tick(&mut self, now: u64, conv: &mut Conversation) -> bool {
        let mut changed = self.unsaid.drain(conv);
        for row in &mut self.rows {
            changed |= row.book.tick(now, conv);
        }
        changed
    }

    /// The login ended: say so once, halt every agent's book, and drop what
    /// waits to be sent, counting the steering requests among it as unsent.
    pub fn signed_out(&mut self, conv: &mut Conversation) {
        if self.stopped {
            return;
        }
        self.say(conv, None, Notice::SignedOut);
        self.stopped = true;
        self.lost = self
            .turns
            .iter()
            .filter(|turn| **turn == Turn::StopAll)
            .count()
            + usize::from(self.flight == Some(Flight::Typed(Turn::StopAll)));
        self.turns.clear();
        self.flight = None;
        for row in &mut self.rows {
            row.book.halt();
        }
    }

    /// Whether the login ended.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// The connection, as the last answer or failure left it.
    pub fn link(&self) -> Link {
        self.link
    }

    /// Whether any agent has an open task, so an indicator turns.
    pub fn animating(&self) -> bool {
        self.rows.iter().any(|row| row.book.animating())
    }

    pub fn counts(&self) -> Counts {
        let listed = || self.rows.iter().filter(|row| row.listed);
        let enrolled = listed()
            .filter(|row| !row.undecided && row.book.standing() == Standing::Enrolled)
            .count();
        let read = !self.stopped && listed().all(|row| row.book.list_read());
        let open = self.rows.iter().map(|row| row.book.tasks().len()).sum();
        let stale = self.stale || self.link != Link::Connected;
        Counts {
            agents: self.complete.then(|| count(enrolled)),
            open: read.then(|| count(open)),
            held: count(self.rows.iter().map(|row| row.book.held().len()).sum()),
            inbox: self.rows.iter().map(|row| row.behind).sum(),
            room: count(self.rows.iter().map(|row| row.book.reports_waiting()).sum()),
            notices: self.unsaid.waiting() > 0
                || self.rows.iter().any(|row| row.book.notices_waiting() > 0),
            stale,
            nothing_waiting: self.complete && !stale && listed().all(|row| row.waiting == 0),
        }
    }

    /// Every open task, held ones first, then the newest number first.
    pub fn tasks(&self) -> Vec<TaskRow> {
        let mut tasks: Vec<TaskRow> = self
            .rows
            .iter()
            .zip(0u16..)
            .flat_map(|(row, who)| {
                row.book.tasks().into_iter().map(move |line| TaskRow {
                    who: Who(who),
                    line,
                })
            })
            .collect();
        tasks.sort_by_key(|t| {
            (
                t.line.state != Some(TaskState::Held),
                Reverse(t.line.number),
            )
        });
        tasks
    }

    /// Every agent the session has listed, in list order.
    pub fn agents(&self) -> Vec<AgentRow> {
        self.rows
            .iter()
            .zip(0u16..)
            .map(|(row, who)| AgentRow {
                who: Who(who),
                standing: (!row.undecided).then(|| row.book.standing()),
                listed: row.listed,
                board: row.board,
                open: row.book.list_read().then(|| count(row.book.tasks().len())),
                waiting: row.behind,
            })
            .collect()
    }

    /// Whether a submit, add, stop, drop or stop of all work is sent and unanswered.
    pub fn steering_in_flight(&self) -> bool {
        match self.flight {
            Some(Flight::Typed(Turn::Agent(who))) => {
                self.rows[usize::from(who.0)].book.steering_in_flight()
            }
            Some(Flight::Typed(Turn::StopAll)) => true,
            Some(Flight::Typed(Turn::Inbox) | Flight::Due(_) | Flight::Roster) | None => false,
        }
    }

    /// Steering requests that were never sent, with any agent.
    pub fn unsent(&self) -> usize {
        let stops = self.turns.iter().filter(|t| **t == Turn::StopAll).count();
        self.lost + stops + self.rows.iter().map(|row| row.book.unsent()).sum::<usize>()
    }

    /// Steering requests refused here or by the kernel, with any agent.
    pub fn not_taken(&self) -> usize {
        self.not_taken
            + self
                .rows
                .iter()
                .map(|row| row.book.not_taken())
                .sum::<usize>()
    }

    fn row(&mut self, who: Who) -> &mut Row {
        &mut self.rows[usize::from(who.0)]
    }

    /// The listed agent named exactly `name`.
    fn find(&self, name: &str) -> Option<Who> {
        self.names
            .iter()
            .zip(&self.rows)
            .zip(0u16..)
            .find(|((n, row), _)| row.listed && *n == name)
            .map(|(_, who)| Who(who))
    }

    /// A new task for `who`, the whole line its text.
    fn submit(&mut self, who: Who, text: Zeroizing<String>, now: u64, conv: &mut Conversation) {
        if self.taskable(who, conv) {
            self.act(who, Action::Submit { text }, now, conv);
        }
    }

    /// Whether `who` may be given a new task; refused here while undecided.
    fn taskable(&mut self, who: Who, conv: &mut Conversation) -> bool {
        if self.row(who).undecided {
            self.not_taken += 1;
            self.say(conv, Some(who), Notice::Undecided);
            return false;
        }
        true
    }

    /// The agent `aim` names for a command on task `number`; otherwise the
    /// command is refused and said.
    fn owner(
        &mut self,
        aim: Aim,
        number: Option<u32>,
        command: Command,
        conv: &mut Conversation,
    ) -> Option<Who> {
        let refusal = match (aim, number) {
            (Aim::To(who), _) => return Some(who),
            (_, Some(n)) => Notice::NoSuchTask(n),
            (_, None) => Notice::NobodyAddressed(Some(command)),
        };
        if matches!(command, Command::Add | Command::Stop | Command::Drop) {
            self.not_taken += 1;
        }
        self.say(conv, None, refusal);
        None
    }

    /// `action` handed to `who`'s book, and one turn for each op it queued.
    fn act(&mut self, who: Who, action: Action, now: u64, conv: &mut Conversation) {
        let book = &mut self.row(who).book;
        let before = book.queued();
        book.act(action, now, conv);
        let queued = book.queued() - before;
        self.turns
            .extend(core::iter::repeat_n(Turn::Agent(who), queued));
    }

    fn status(&mut self, now: u64, conv: &mut Conversation) {
        let mut any = false;
        for row in self.rows.iter_mut().filter(|row| row.book.animating()) {
            any = true;
            row.book.act(Action::Status { task: None }, now, conv);
        }
        let unread = self
            .rows
            .iter()
            .any(|row| row.listed && !row.book.list_read());
        if unread {
            self.say(conv, None, Notice::TasksNotRead);
        } else if !any {
            self.say(conv, None, Notice::NoOpenTasks);
        }
    }

    fn stopped_all(&mut self, answer: Result<Answer, Failure>, conv: &mut Conversation) {
        self.link = link_of(answer.as_ref().map(|_| ())).unwrap_or(self.link);
        let relist = match answer {
            Ok(Answer::StoppedAll(all)) => {
                let stopped = Notice::StoppedAll {
                    stopped: all.stopped,
                    dropped: all.dropped,
                    aborted: all.aborted,
                };
                self.say(conv, None, stopped);
                self.say(conv, None, Notice::StopAllApplied(all.applied));
                true
            }
            Ok(_) => {
                self.link = Link::Unreadable;
                self.say(conv, None, Notice::UnexpectedAnswer);
                true
            }
            Err(e) => {
                self.not_taken += 1;
                self.say(conv, None, steer_failure(Sent::StopAll, &e));
                e.unknown()
            }
        };
        if relist {
            for row in &mut self.rows {
                row.book.relist();
            }
        }
    }

    fn refuse(&mut self, conv: &mut Conversation, why: Notice) {
        self.not_taken += 1;
        self.say(conv, None, why);
    }

    fn say(&mut self, conv: &mut Conversation, who: Option<Who>, notice: Notice) {
        self.unsaid.say(conv, who, notice);
    }

    fn answer(&mut self, conv: &mut Conversation, notice: Notice) {
        #[cfg(test)]
        self.answers.push(notice.clone());
        self.say(conv, None, notice);
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The line cut down to `range` in its own buffer, so the text is not copied.
fn narrowed(mut line: Zeroizing<String>, range: Range<usize>) -> Zeroizing<String> {
    line.truncate(range.end);
    line.replace_range(..range.start, "");
    line
}

/// The bytes `a` and `b` share from their start, on a character boundary.
fn common(a: &str, b: &str) -> usize {
    a.char_indices()
        .zip(b.chars())
        .find(|((_, x), y)| x != y)
        .map_or(a.len().min(b.len()), |((at, _), _)| at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notice::{Cause, Command, Sent};
    use crate::store::{Body, EntryId};
    use crate::text::{Escaper, Flow};
    use maknae_proto::{
        AgentStanding, StoppedAllView, TaskCursor, TaskId, TaskRef, TaskState, TaskView,
    };

    const HOBI: Who = Who(0);
    const JIN: Who = Who(1);
    const JIMIN: Who = Who(2);
    const REFUSED: Failure = Failure::Refused {
        outcome_unknown: true,
    };

    fn entry(name: &str, standing: AgentStanding) -> AgentEntry {
        AgentEntry {
            agent: name.into(),
            standing,
            waiting: 0,
            board: false,
        }
    }

    fn enrolled(names: &[&str]) -> Vec<AgentEntry> {
        names
            .iter()
            .map(|name| entry(name, AgentStanding::Enrolled))
            .collect()
    }

    fn task(n: u8) -> TaskRef {
        TaskRef::from_id(&TaskId([n; 16]))
    }

    fn view(n: u8, state: TaskState) -> TaskView {
        TaskView {
            task: task(n),
            agent: "hobi".into(),
            state,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(u64::from(n)),
            bindings: vec![],
            reach: vec![],
        }
    }

    /// A call without its secrets, to compare.
    #[derive(Clone, PartialEq, Eq, Debug)]
    enum Got {
        Submit(Who, String),
        Add(Who, TaskRef, String),
        Stop(Who, TaskRef),
        Drop(Who, TaskRef),
        Status(Who, TaskRef),
        List(Who),
        Other(Who),
        StopAll,
        Agents,
    }

    fn got(call: Call) -> Got {
        match call {
            Call::Agent(who, Op::Submit { text }) => Got::Submit(who, text.expose().into()),
            Call::Agent(who, Op::Add { task, text, .. }) => {
                Got::Add(who, task, text.expose().into())
            }
            Call::Agent(who, Op::Stop { task }) => Got::Stop(who, task),
            Call::Agent(who, Op::Drop { task }) => Got::Drop(who, task),
            Call::Agent(who, Op::Status { task }) => Got::Status(who, task),
            Call::Agent(who, Op::ListAll) => Got::List(who),
            Call::Agent(who, Op::Collect { .. } | Op::Poll { .. } | Op::StopAll) => Got::Other(who),
            Call::StopAll => Got::StopAll,
            Call::Agents => Got::Agents,
        }
    }

    struct Text(String);

    impl Escaper for Text {
        fn raw(&mut self, piece: &str) -> Flow {
            self.0.push_str(piece);
            Flow::More
        }
    }

    struct Run {
        desk: Desk,
        conv: Conversation,
        now: u64,
        /// The kernel the background reads: the agent list, and each agent's tasks.
        entries: Vec<AgentEntry>,
        undecided: u32,
        lists: alloc::collections::BTreeMap<u16, Vec<TaskView>>,
        /// Each agent whose tasks the background listed, not yet looked at.
        relisted: Vec<Who>,
    }

    impl Run {
        fn new(entries: &[AgentEntry], undecided: u32, address: Option<&str>) -> Run {
            Run {
                desk: Desk::new(entries, undecided, address),
                conv: Conversation::new(1 << 20, 4096),
                now: 0,
                entries: entries.to_vec(),
                undecided,
                lists: alloc::collections::BTreeMap::new(),
                relisted: Vec::new(),
            }
        }

        fn open(names: &[&str], address: Option<&str>) -> Run {
            Run::new(&enrolled(names), 0, address)
        }

        fn enter(&mut self, line: &str) -> Went {
            self.desk
                .enter(Zeroizing::new(line.into()), self.now, &mut self.conv)
        }

        /// The next call a typed line queued; the background's calls before it
        /// are answered from the kernel `Run` keeps.
        fn next(&mut self) -> Option<Got> {
            loop {
                let call = self.desk.next_op(self.now, &self.conv)?;
                if matches!(self.desk.flight, Some(Flight::Typed(_))) {
                    return Some(got(call));
                }
                self.background(call);
            }
        }

        fn background(&mut self, call: Call) {
            let answer = match call {
                Call::Agent(who, Op::ListAll) => {
                    self.relisted.push(who);
                    Answer::Tasks(self.lists.get(&who.0).cloned().unwrap_or_default())
                }
                Call::Agent(who, Op::Poll { after }) => {
                    let after = after.map_or(0, |cursor| cursor.seq());
                    let entries = self.lists.get(&who.0).cloned().unwrap_or_default();
                    Answer::Page(TaskPage {
                        entries: entries
                            .into_iter()
                            .filter(|view| view.cursor.seq() > after)
                            .collect(),
                        next: None,
                    })
                }
                Call::Agents => Answer::Agents {
                    entries: self.entries.clone(),
                    undecided: self.undecided,
                },
                other => panic!("the background asked {:?}", got(other)),
            };
            self.answer(Ok(answer));
        }

        fn answer(&mut self, answer: Result<Answer, Failure>) {
            self.desk.done(answer, self.now, &mut self.conv);
        }

        /// `line` sent and answered as the submit of task `n`: who got it, and its number.
        fn task(&mut self, line: &str, n: u8) -> (Who, u32) {
            self.enter(line);
            let Some(Got::Submit(who, _)) = self.next() else {
                panic!("{line:?} sent no submit");
            };
            self.answer(Ok(Answer::Submitted(view(n, TaskState::Queued), vec![])));
            match self.notices().last() {
                Some((_, Notice::Submitted(number) | Notice::StartedBeside(number))) => {
                    (who, *number)
                }
                other => panic!("{other:?}"),
            }
        }

        /// `who`'s tasks at the kernel are `views`, and its book has read them.
        fn listed(&mut self, who: Who, views: Vec<TaskView>) {
            self.lists.insert(who.0, views);
            for relist in [false, true] {
                if relist {
                    self.desk.rows[usize::from(who.0)].book.relist();
                }
                while let Some(call) = self.desk.next_op(self.now, &self.conv) {
                    assert!(!matches!(self.desk.flight, Some(Flight::Typed(_))));
                    let read = matches!(call, Call::Agent(w, Op::ListAll) if w == who);
                    self.background(call);
                    if read {
                        self.relisted.retain(|w| *w != who);
                        return;
                    }
                }
            }
            panic!("{who:?}'s tasks were never listed");
        }

        /// Whether `who`'s book listed its tasks in the background, or has a list due.
        fn relisting(&mut self, who: Who) -> bool {
            if let Some(at) = self.relisted.iter().position(|w| *w == who) {
                self.relisted.remove(at);
                return true;
            }
            let book = &mut self.desk.rows[usize::from(who.0)].book;
            let due = book.next_due(self.now, &self.conv, false, false);
            let relisting = matches!(due, Some(Op::ListAll));
            if due.is_some() {
                book.done(Ok(Answer::Tasks(vec![])), self.now, &mut self.conv);
            }
            relisting
        }

        fn entries(&self) -> Vec<(Option<Who>, Body, String)> {
            let mut out = Vec::new();
            let mut at = self.conv.first();
            while let Some(id) = at {
                let mut text = Text(String::new());
                self.conv.read(id, 0, &mut text);
                out.push((self.conv.who(id), self.conv.body(id).unwrap(), text.0));
                at = self.conv.next(id);
            }
            out
        }

        fn notices(&self) -> Vec<(Option<Who>, Notice)> {
            self.entries()
                .into_iter()
                .filter_map(|(who, body, _)| match body {
                    Body::Notice(notice) => Some((who, notice)),
                    _ => None,
                })
                .collect()
        }

        fn requests(&self) -> Vec<(Option<Who>, Option<u32>, String)> {
            self.entries()
                .into_iter()
                .filter_map(|(who, body, text)| match body {
                    Body::Request { add_to } => Some((who, add_to, text)),
                    _ => None,
                })
                .collect()
        }
    }

    #[test]
    fn plain_text_goes_to_the_addressed_agent_and_to_no_other() {
        let mut run = Run::open(&["hobi", "jin", "jimin"], Some("jin"));
        assert_eq!(run.desk.addressed(), Some(JIN));
        assert_eq!(run.enter("tidy my downloads"), Went::Stay);
        assert_eq!(
            run.next(),
            Some(Got::Submit(JIN, "tidy my downloads".into()))
        );
        assert_eq!(run.next(), None, "one verb in flight");
        for who in [HOBI, JIMIN] {
            assert_eq!(run.desk.rows[usize::from(who.0)].book.queued(), 0);
        }
        run.answer(Ok(Answer::Submitted(view(1, TaskState::Queued), vec![])));
        assert_eq!(run.next(), None, "nothing more was typed");
        assert_eq!(
            run.requests(),
            [(Some(JIN), None, "tidy my downloads".into())]
        );
    }

    #[test]
    fn at_name_with_text_gives_that_agent_one_task_and_the_address_stays() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        run.enter("@jin tidy my downloads");
        assert_eq!(
            run.next(),
            Some(Got::Submit(JIN, "tidy my downloads".into()))
        );
        assert_eq!(run.desk.addressed(), Some(HOBI));
        assert_eq!(
            run.requests(),
            [(Some(JIN), None, "tidy my downloads".into())]
        );
        run.answer(Ok(Answer::Submitted(view(1, TaskState::Queued), vec![])));
        run.enter("and the desktop");
        assert_eq!(
            run.next(),
            Some(Got::Submit(HOBI, "and the desktop".into()))
        );
        assert_eq!(run.desk.not_taken(), 0);
    }

    #[test]
    fn at_name_alone_moves_the_address_and_sends_nothing() {
        let mut run = Run::open(&["hobi", "jin", "jimin"], Some("hobi"));
        for (line, to) in [("@jin", JIN), ("@jimin \n", JIMIN), ("@hobi", HOBI)] {
            assert_eq!(run.enter(line), Went::Stay);
            assert_eq!(run.desk.addressed(), Some(to), "{line:?}");
            assert_eq!(run.next(), None, "{line:?}");
            assert_eq!(run.notices().last(), Some(&(Some(to), Notice::Addressing)));
        }
        assert!(run.requests().is_empty());
        assert_eq!(run.desk.not_taken(), 0);
        run.enter("tidy");
        assert_eq!(run.next(), Some(Got::Submit(HOBI, "tidy".into())));
    }

    #[test]
    fn with_nobody_addressed_plain_text_is_not_sent() {
        let mut run = Run::open(&["hobi", "jin"], None);
        assert_eq!(run.desk.addressed(), None);
        assert_eq!(run.enter("tidy my downloads"), Went::Stay);
        assert_eq!(run.next(), None);
        assert!(run.requests().is_empty());
        assert_eq!(run.notices(), [(None, Notice::NobodyAddressed(None))]);
        assert_eq!(run.desk.not_taken(), 1);
        assert_eq!(run.desk.unsent(), 0);
    }

    #[test]
    fn an_address_not_on_the_list_opens_with_nobody_addressed() {
        assert_eq!(Run::open(&["hobi"], Some("jin")).desk.addressed(), None);
        assert_eq!(Run::open(&["hobi"], Some("hob")).desk.addressed(), None);
        assert_eq!(
            Run::open(&["hobi"], Some("hobi")).desk.addressed(),
            Some(HOBI)
        );
        let entries = [
            entry("hobi", AgentStanding::Enrolled),
            entry("jin", AgentStanding::Undecided),
        ];
        assert_eq!(
            Run::new(&entries, 0, Some("jin")).desk.addressed(),
            Some(JIN)
        );
    }

    #[test]
    fn a_name_off_the_list_sends_nothing_and_the_notice_holds_none_of_the_input() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        for line in [
            "@SENTINEL tidy SENTINEL",
            "@jinSENTINEL tidy SENTINEL",
            "@SENTINEL",
            "@hob SENTINEL",
        ] {
            assert_eq!(run.enter(line), Went::Stay);
            assert_eq!(run.next(), None, "{line:?}");
            assert_eq!(run.notices().last(), Some(&(None, Notice::NotAnAgent)));
        }
        assert_eq!(run.desk.addressed(), Some(HOBI));
        assert!(run.requests().is_empty());
        for (_, body, text) in run.entries() {
            assert!(!text.contains("SENTINEL"), "{text:?}");
            assert!(!format!("{body:?}").contains("SENTINEL"), "{body:?}");
        }
        assert_eq!(run.desk.not_taken(), 3, "@SENTINEL alone was no request");
    }

    #[test]
    fn an_unlisted_name_alone_is_said_and_not_counted_as_not_taken() {
        for (undecided, notice) in [(0, Notice::NotAnAgent), (1, Notice::ListIncomplete)] {
            let mut run = Run::new(&enrolled(&["hobi"]), undecided, Some("hobi"));
            run.enter("@jin");
            assert_eq!(run.notices(), [(None, notice.clone())]);
            assert_eq!(
                run.desk.not_taken(),
                0,
                "{notice:?}: nothing was to be sent"
            );
            run.enter("@jin tidy");
            assert_eq!(run.notices().last(), Some(&(None, notice.clone())));
            assert_eq!(run.desk.not_taken(), 1, "{notice:?}: a request was");
            assert_eq!(run.next(), None);
        }
    }

    #[test]
    fn a_name_missing_from_an_incomplete_list_says_try_again() {
        let cases = [
            (enrolled(&["hobi"]), 1),
            (
                vec![
                    entry("hobi", AgentStanding::Enrolled),
                    entry("jimin", AgentStanding::Undecided),
                ],
                0,
            ),
        ];
        for (entries, undecided) in cases {
            let mut run = Run::new(&entries, undecided, Some("hobi"));
            for line in ["@jin tidy", "@jin"] {
                run.enter(line);
                assert_eq!(run.next(), None);
                assert_eq!(run.notices().last(), Some(&(None, Notice::ListIncomplete)));
            }
            assert_eq!(run.desk.addressed(), Some(HOBI));
            assert!(run.requests().is_empty());
        }
        let mut run = Run::new(&enrolled(&["hobi"]), 0, None);
        run.enter("@jin tidy");
        assert_eq!(run.notices(), [(None, Notice::NotAnAgent)]);
    }

    #[test]
    fn an_undecided_agent_is_not_tasked_and_its_tasks_are_still_steered() {
        let entries = [
            entry("hobi", AgentStanding::Enrolled),
            entry("jin", AgentStanding::Undecided),
        ];
        let mut run = Run::new(&entries, 0, Some("jin"));
        for line in ["tidy", "@jin tidy"] {
            run.enter(line);
            assert_eq!(run.next(), None, "{line:?}");
            assert_eq!(run.notices().last(), Some(&(Some(JIN), Notice::Undecided)));
        }
        assert!(run.requests().is_empty());
        assert_eq!(run.desk.not_taken(), 2);
        run.enter("@hobi");
        run.enter("@jin");
        assert_eq!(run.desk.addressed(), Some(JIN));
        run.listed(JIN, vec![view(5, TaskState::Working)]);
        assert!(run.desk.rows[1].book.has(1));
        let steered = [
            ("/stop 1", Got::Stop(JIN, task(5))),
            ("/status 1", Got::Status(JIN, task(5))),
            ("/add more", Got::Add(JIN, task(5), "more".into())),
            ("/drop", Got::Drop(JIN, task(5))),
            ("/list", Got::List(JIN)),
        ];
        for (line, want) in steered {
            run.enter(line);
            assert_eq!(run.next(), Some(want), "{line:?}");
            run.answer(Ok(Answer::View(view(5, TaskState::Working))));
        }
        assert_eq!(run.desk.not_taken(), 2);
    }

    #[test]
    fn a_numbered_command_goes_to_the_agent_that_owns_the_number_whoever_is_addressed() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        assert_eq!(run.task("@jin one", 1), (JIN, 1));
        assert_eq!(run.task("two", 2), (HOBI, 2));
        for (address, line, want) in [
            ("@hobi", "/stop 1", Got::Stop(JIN, task(1))),
            ("@hobi", "/drop #1", Got::Drop(JIN, task(1))),
            ("@hobi", "/status 1", Got::Status(JIN, task(1))),
            (
                "@hobi",
                "/add 1 also the logs",
                Got::Add(JIN, task(1), "also the logs".into()),
            ),
            ("@jin", "/stop 2", Got::Stop(HOBI, task(2))),
            (
                "@jin",
                "/add 2 more",
                Got::Add(HOBI, task(2), "more".into()),
            ),
        ] {
            run.enter(address);
            run.enter(line);
            assert_eq!(run.next(), Some(want), "{line:?}");
            run.answer(Ok(Answer::View(view(1, TaskState::Working))));
        }
        let adds: Vec<_> = run
            .requests()
            .into_iter()
            .filter(|(_, add_to, _)| add_to.is_some())
            .collect();
        assert_eq!(
            adds,
            [
                (Some(JIN), Some(1), "also the logs".into()),
                (Some(HOBI), Some(2), "more".into())
            ]
        );
        let mut nobody = Run::open(&["hobi", "jin"], None);
        assert_eq!(nobody.task("@jin one", 1), (JIN, 1));
        nobody.enter("/stop 1");
        assert_eq!(nobody.next(), Some(Got::Stop(JIN, task(1))));
        nobody.answer(Ok(Answer::View(view(1, TaskState::Working))));
        for line in ["/stop 9", "/add 9 x", "/drop 9", "/status 9"] {
            nobody.enter(line);
            assert_eq!(nobody.next(), None, "{line:?}");
            assert_eq!(
                nobody.notices().last(),
                Some(&(None, Notice::NoSuchTask(9)))
            );
        }
        assert_eq!(nobody.desk.not_taken(), 3, "a status is not a request");
    }

    #[test]
    fn a_command_without_a_number_acts_on_the_addressed_agent_and_is_refused_with_nobody_addressed()
    {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        run.task("one", 1);
        run.task("@jin two", 2);
        run.enter("@jin");
        for (line, want) in [
            ("/stop", Got::Stop(JIN, task(2))),
            ("/add more", Got::Add(JIN, task(2), "more".into())),
            ("/drop", Got::Drop(JIN, task(2))),
            ("/list", Got::List(JIN)),
        ] {
            run.enter(line);
            assert_eq!(run.next(), Some(want), "{line:?}");
            run.answer(Ok(Answer::View(view(2, TaskState::Working))));
        }
        let mut run = Run::open(&["hobi", "jin"], None);
        for (line, command) in [
            ("/stop", Command::Stop),
            ("/add more", Command::Add),
            ("/drop", Command::Drop),
            ("/list", Command::List),
        ] {
            run.enter(line);
            assert_eq!(run.next(), None, "{line:?}");
            assert_eq!(
                run.notices().last(),
                Some(&(None, Notice::NobodyAddressed(Some(command))))
            );
        }
        assert!(run.requests().is_empty());
        assert_eq!(run.desk.not_taken(), 3, "a list is not a request");
    }

    #[test]
    fn typed_requests_go_out_in_the_order_typed_across_agents_and_stop_all() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        for line in [
            "one",
            "@jin two",
            "/stop all",
            "three",
            "/inbox",
            "@jin four",
        ] {
            run.enter(line);
        }
        let mut sent = Vec::new();
        while let Some(call) = run.next() {
            assert!(run.desk.in_flight());
            assert_eq!(run.next(), None, "one verb in flight");
            run.now += 3_000;
            let answer = match call {
                Got::StopAll => Ok(Answer::StoppedAll(StoppedAllView {
                    stopped: 0,
                    dropped: 0,
                    aborted: 0,
                    applied: true,
                })),
                Got::Agents => Err(REFUSED),
                _ => Ok(Answer::Submitted(view(1, TaskState::Queued), vec![])),
            };
            run.answer(answer);
            assert!(!run.desk.in_flight());
            sent.push(call);
        }
        assert_eq!(
            sent,
            [
                Got::Submit(HOBI, "one".into()),
                Got::Submit(JIN, "two".into()),
                Got::StopAll,
                Got::Submit(HOBI, "three".into()),
                Got::Agents,
                Got::Submit(JIN, "four".into()),
            ]
        );
    }

    #[test]
    fn a_turn_whose_book_halted_is_passed_over() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        run.enter("one");
        run.enter("@jin two");
        run.desk.rows[0].book.halt();
        assert_eq!(run.next(), Some(Got::Submit(JIN, "two".into())));
    }

    #[test]
    fn tab_after_at_adds_the_rest_of_the_only_listed_name_or_the_common_prefix() {
        let run = Run::open(&["hobi"], None);
        assert_eq!(run.desk.complete("@ho").as_deref(), Some("bi "));
        assert_eq!(run.desk.complete("@").as_deref(), Some("hobi "));
        assert_eq!(run.desk.complete("@hobi").as_deref(), Some(" "));
        let mut run = Run::open(&["jin", "jimin", "hobi"], None);
        assert_eq!(run.desk.complete("@ji"), None, "nothing to add");
        assert_eq!(run.desk.complete("@j").as_deref(), Some("i"));
        assert_eq!(run.desk.complete("@jim").as_deref(), Some("in "));
        for line in [
            "@ho ", "@ho x", "@j\n", "@x", "ho", "", "/ho", " @ho", "@hobix",
        ] {
            assert_eq!(run.desk.complete(line), None, "{line:?}");
        }
        run.desk.rows[1].listed = false;
        assert_eq!(run.desk.complete("@j").as_deref(), Some("in "));
        assert_eq!(run.desk.complete("@jim"), None);
        let run = Run::open(&["가나", "가다"], None);
        assert_eq!(run.desk.complete("@").as_deref(), Some("가"));
        assert_eq!(run.desk.complete("@가다").as_deref(), Some(" "));
    }

    #[test]
    fn aim_names_where_enter_sends() {
        let lines = [
            "tidy",
            "",
            "  ",
            "@jin tidy",
            "@jin",
            "@hobi tidy",
            "@jimin tidy",
            "@nobody tidy",
            "@",
            "@ tidy",
            "@ji tidy",
            " @jin tidy",
            "@jin\ntidy",
            "/stop",
            "/drop",
            "/add tidy",
            "/list",
            "/stop 1",
            "/drop 2",
            "/add 1 more",
            "/add 2 more",
            "/status 1",
            "/status 2",
            "/stop 9",
            "/add 9 more",
            "/status 9",
            "/stop all",
            "/status",
            "/tasks",
            "/inbox",
            "/agents",
            "/theme",
            "/theme light",
            "/theme 9x",
            "/help",
            "/bye",
            "/",
            "/frob",
            "/add",
            "/stop x",
            "/list x",
        ];
        let standings = [
            AgentStanding::Enrolled,
            AgentStanding::Contained,
            AgentStanding::Withdrawn,
            AgentStanding::Undecided,
        ];
        let mut queued_any = 0;
        for line in lines {
            for address in [None, Some("hobi"), Some("jin")] {
                for standing in standings {
                    let entries = [
                        entry("hobi", AgentStanding::Enrolled),
                        entry("jin", standing),
                    ];
                    let mut run = Run::new(&entries, 0, address);
                    run.listed(Who(1), vec![view(1, TaskState::Working)]);
                    run.listed(Who(0), vec![view(2, TaskState::Working)]);
                    assert!(run.desk.turns.is_empty());
                    let books = |run: &Run| -> Vec<usize> {
                        run.desk.rows.iter().map(|row| row.book.queued()).collect()
                    };
                    let before = books(&run);
                    let aim = run.desk.aim(line);
                    run.enter(line);
                    let queued: Vec<Turn> = run.desk.turns.iter().copied().collect();
                    let grew: Vec<Who> = books(&run)
                        .iter()
                        .zip(&before)
                        .zip(0u16..)
                        .filter(|((after, before), _)| after > before)
                        .map(|(_, who)| Who(who))
                        .collect();
                    let case = (line, address, standing, aim, &queued, &grew);
                    let number = line
                        .strip_prefix('/')
                        .and_then(|rest| rest.split_whitespace().nth(1))
                        .and_then(|word| word.parse::<u32>().ok());
                    match aim {
                        Aim::To(who) => {
                            assert!(queued.iter().all(|t| *t == Turn::Agent(who)), "{case:?}");
                            assert!(grew.iter().all(|w| *w == who), "{case:?}");
                            match number {
                                Some(n) => {
                                    assert_eq!(who, Who(if n == 1 { 1 } else { 0 }), "{case:?}")
                                }
                                None if line.starts_with('@') => assert_eq!(
                                    run.desk.names()[usize::from(who.0)],
                                    line[1..].split_whitespace().next().unwrap(),
                                    "{case:?}"
                                ),
                                None => {
                                    let addressed = ["/stop", "/drop", "/add tidy", "/list"];
                                    assert!(
                                        !line.starts_with('/') || addressed.contains(&line),
                                        "{case:?}"
                                    );
                                    assert_eq!(
                                        address.and_then(|a| run.desk.find(a)),
                                        Some(who),
                                        "{case:?}"
                                    );
                                }
                            }
                        }
                        Aim::All => {
                            assert_eq!(line, "/stop all");
                            assert_eq!(queued, [Turn::StopAll], "{case:?}");
                            assert!(grew.is_empty(), "{case:?}");
                        }
                        Aim::Nobody => {
                            assert_eq!(address, None, "{case:?}");
                            assert!(queued.is_empty() && grew.is_empty(), "{case:?}");
                        }
                        Aim::Unknown => {
                            assert!(line.starts_with('@') || number == Some(9), "{case:?}");
                            assert!(queued.is_empty() && grew.is_empty(), "{case:?}");
                        }
                        Aim::Command => {
                            assert!(line.starts_with('/') && number.is_none(), "{case:?}");
                            let reads = match line {
                                "/inbox" => queued == [Turn::Inbox] && grew.is_empty(),
                                _ => queued.is_empty() && grew.is_empty(),
                            };
                            assert!(reads, "{case:?}");
                        }
                    }
                    queued_any += usize::from(!queued.is_empty() || !grew.is_empty());
                }
            }
        }
        assert!(queued_any > 100, "the table queues: {queued_any}");
    }

    #[test]
    fn an_agent_on_hold_can_be_addressed_and_refuses_a_task_as_line_mode_does() {
        for (standing, refusal) in [
            (AgentStanding::Contained, Notice::AgentContained),
            (AgentStanding::Removed, Notice::AgentRemoved),
            (AgentStanding::Withdrawn, Notice::Withdrawn),
        ] {
            let entries = [
                entry("hobi", standing),
                entry("jin", AgentStanding::Enrolled),
            ];
            let mut run = Run::new(&entries, 0, Some("hobi"));
            assert_eq!(run.desk.addressed(), Some(HOBI));
            run.enter("@jin");
            run.enter("@hobi");
            assert_eq!(run.desk.addressed(), Some(HOBI));
            for line in ["tidy", "@hobi tidy"] {
                run.enter(line);
                assert_eq!(run.next(), None, "{standing:?} {line:?}");
                assert_eq!(run.notices().last(), Some(&(Some(HOBI), refusal.clone())));
            }
            assert!(run.requests().is_empty());
            assert_eq!(run.desk.not_taken(), 2);
            run.enter("@jin tidy");
            assert_eq!(run.next(), Some(Got::Submit(JIN, "tidy".into())));
        }
    }

    #[test]
    fn status_without_a_number_says_when_some_listed_agents_tasks_were_not_read() {
        let mut run = Run::open(&["hobi", "jin", "jimin"], None);
        run.enter("/status");
        assert_eq!(run.notices(), [(None, Notice::TasksNotRead)]);
        run.listed(HOBI, vec![view(1, TaskState::Working)]);
        run.listed(JIN, vec![]);
        let said = |run: &mut Run| {
            let before = run.notices().len();
            run.enter("/status");
            assert_eq!(run.next(), None);
            run.notices()[before..]
                .iter()
                .map(|(who, notice)| match notice {
                    Notice::Status { task, .. } => (*who, Some(task.number)),
                    _ => (*who, None),
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(said(&mut run), [(Some(HOBI), Some(1)), (None, None)]);
        assert_eq!(run.notices().last(), Some(&(None, Notice::TasksNotRead)));
        run.desk.rows[2].listed = false;
        assert_eq!(
            said(&mut run),
            [(Some(HOBI), Some(1))],
            "only listed agents count"
        );

        let mut run = Run::open(&["hobi", "jin"], None);
        run.listed(HOBI, vec![]);
        run.enter("/status");
        assert_eq!(run.notices(), [(None, Notice::TasksNotRead)]);
        run.listed(JIN, vec![]);
        run.enter("/status");
        assert_eq!(run.notices().last(), Some(&(None, Notice::NoOpenTasks)));
    }

    #[test]
    fn status_without_a_number_lists_every_agents_open_tasks() {
        let mut run = Run::open(&["hobi", "jin", "jimin"], Some("jimin"));
        for who in [HOBI, JIN, JIMIN] {
            run.listed(who, vec![]);
        }
        run.enter("/status");
        assert_eq!(run.notices(), [(None, Notice::NoOpenTasks)]);
        run.task("@hobi one", 1);
        run.task("@jin two", 2);
        run.task("@hobi three", 3);
        let before = run.notices().len();
        run.enter("/status");
        assert_eq!(run.next(), None);
        let said: Vec<_> = run.notices()[before..]
            .iter()
            .map(|(who, notice)| match notice {
                Notice::Status { task, .. } => (*who, task.number),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(said, [(Some(HOBI), 1), (Some(HOBI), 3), (Some(JIN), 2)]);
    }

    #[test]
    fn more_than_1024_agents_are_cut_and_the_list_counts_as_incomplete() {
        let names: Vec<String> = (0..1500).map(|n| format!("a{n}")).collect();
        let entries: Vec<AgentEntry> = names
            .iter()
            .map(|name| entry(name, AgentStanding::Enrolled))
            .collect();
        let mut run = Run::new(&entries, 0, None);
        assert_eq!(run.desk.names().len(), AGENTS_MAX);
        assert_eq!(run.desk.names()[..], names[..AGENTS_MAX]);
        run.enter("@a1023 tidy");
        assert_eq!(run.next(), Some(Got::Submit(Who(1023), "tidy".into())));
        run.enter("@a1024 tidy");
        assert_eq!(run.notices().last(), Some(&(None, Notice::ListIncomplete)));
        let mut whole = Run::new(&entries[..AGENTS_MAX], 0, None);
        assert_eq!(whole.desk.names().len(), AGENTS_MAX);
        whole.enter("@a1024 tidy");
        assert_eq!(whole.notices(), [(None, Notice::NotAnAgent)]);
    }

    #[test]
    fn leaving_warns_once_of_requests_unanswered_with_any_agent() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        assert_eq!(run.desk.leave(&mut run.conv), Went::Leave);
        assert!(run.notices().is_empty());
        for line in ["one", "@jin two", "/stop all", "/inbox", "@jin /list"] {
            run.enter(line);
        }
        assert!(matches!(run.next(), Some(Got::Submit(HOBI, _))));
        assert_eq!(run.enter("/bye"), Went::Stay);
        assert_eq!(run.notices(), [(None, Notice::Unanswered(5))]);
        assert_eq!(run.desk.leave(&mut run.conv), Went::Leave);
        assert_eq!(run.enter("/bye"), Went::Leave);
        assert_eq!(run.notices().len(), 1, "warned once");
        run.enter("/help");
        assert_eq!(
            run.desk.leave(&mut run.conv),
            Went::Stay,
            "warned again after a line"
        );
        assert_eq!(run.notices().last(), Some(&(None, Notice::Unanswered(5))));
    }

    #[test]
    fn a_multi_line_at_request_sends_every_line_after_the_name() {
        let mut run = Run::open(&["hobi", "jin"], Some("hobi"));
        for (line, text) in [
            ("@jin first\nsecond\n  third  \n", "first\nsecond\n  third"),
            ("@jin\nfirst\nsecond", "first\nsecond"),
        ] {
            run.enter(line);
            assert_eq!(run.next(), Some(Got::Submit(JIN, text.into())));
            run.answer(Ok(Answer::Submitted(view(1, TaskState::Queued), vec![])));
        }
        let texts: Vec<_> = run
            .requests()
            .into_iter()
            .map(|(_, _, text)| text)
            .collect();
        assert_eq!(texts, ["first\nsecond\n  third", "first\nsecond"]);
    }

    #[test]
    fn stop_all_makes_every_open_task_a_session_task_and_its_answer_relists_every_book() {
        let mut run = Run::open(&["hobi", "jin"], None);
        run.listed(HOBI, vec![view(1, TaskState::Working)]);
        run.listed(
            JIN,
            vec![view(2, TaskState::Held), view(3, TaskState::Closed)],
        );
        assert!(!run.desk.rows[0].book.is_here(1));
        assert!(!run.desk.rows[1].book.is_here(2));
        let before = run.notices().len();
        run.enter("/stop all");
        assert!(run.desk.rows[0].book.is_here(1));
        assert!(run.desk.rows[1].book.is_here(2));
        assert_eq!(run.next(), Some(Got::StopAll));
        assert!(run.desk.steering_in_flight());
        assert!(!run.relisting(HOBI) && !run.relisting(JIN));
        run.answer(Ok(Answer::StoppedAll(StoppedAllView {
            stopped: 2,
            dropped: 1,
            aborted: 0,
            applied: false,
        })));
        assert_eq!(
            run.notices()[before..],
            [
                (
                    None,
                    Notice::StoppedAll {
                        stopped: 2,
                        dropped: 1,
                        aborted: 0
                    }
                ),
                (None, Notice::StopAllApplied(false)),
            ]
        );
        assert!(run.relisting(HOBI) && run.relisting(JIN));
        assert_eq!(run.desk.not_taken(), 0);
    }

    #[test]
    fn a_stop_all_that_fails_is_said_and_not_taken_and_relists_only_when_it_may_have_applied() {
        let unreachable = Failure::Unreachable { maybe_sent: false };
        let cases = [
            (
                Err(unreachable),
                Notice::NotSent {
                    sent: Sent::StopAll,
                    cause: Cause::Unreachable,
                },
                false,
                1,
            ),
            (Err(REFUSED), Notice::OutcomeUnknown(Sent::StopAll), true, 1),
            (
                Err(Failure::Refused {
                    outcome_unknown: false,
                }),
                Notice::Refused,
                false,
                1,
            ),
            (Ok(Answer::Tasks(vec![])), Notice::UnexpectedAnswer, true, 0),
        ];
        for (answer, notice, relists, not_taken) in cases {
            let mut run = Run::open(&["hobi", "jin"], None);
            run.listed(HOBI, vec![]);
            run.listed(JIN, vec![]);
            run.enter("/stop all");
            assert_eq!(run.next(), Some(Got::StopAll));
            run.answer(answer);
            assert_eq!(run.notices(), [(None, notice.clone())]);
            assert_eq!(run.relisting(HOBI), relists, "{notice:?}");
            assert_eq!(run.relisting(JIN), relists, "{notice:?}");
            assert_eq!(run.desk.not_taken(), not_taken, "{notice:?}");
        }
    }

    #[test]
    fn tasks_relists_every_listed_book_and_agents_and_inbox_send_no_agent_anything() {
        let mut run = Run::open(&["hobi", "jin", "jimin"], None);
        for who in [HOBI, JIN, JIMIN] {
            run.listed(who, vec![]);
        }
        run.desk.rows[2].listed = false;
        assert_eq!(run.enter("/tasks"), Went::Tasks);
        assert_eq!(run.next(), None);
        assert!(run.relisting(HOBI) && run.relisting(JIN));
        assert!(!run.relisting(JIMIN));
        assert_eq!(run.enter("/agents"), Went::Agents);
        assert_eq!(run.next(), None);
        assert_eq!(run.enter("/inbox"), Went::Stay);
        assert_eq!(run.next(), Some(Got::Agents));
        assert!(!run.desk.steering_in_flight());
        run.answer(Err(REFUSED));
        assert_eq!(run.next(), None);
        for (line, usage) in [
            ("/tasks all", Command::Tasks),
            ("/inbox 2", Command::Inbox),
            ("/agents x", Command::Agents),
        ] {
            assert_eq!(run.enter(line), Went::Stay);
            assert_eq!(run.notices().last(), Some(&(None, Notice::Usage(usage))));
        }
        assert!(run.requests().is_empty());
        assert_eq!(run.desk.not_taken(), 0);
    }

    #[test]
    fn theme_lists_or_wears_a_palette_and_asks_the_kernel_nothing_even_signed_out() {
        let mut run = Run::open(&["hobi"], Some("hobi"));
        for signed_out in [false, true] {
            if signed_out {
                run.desk.signed_out(&mut run.conv);
            }
            let before = run.notices().len();
            assert_eq!(run.enter("/theme"), Went::Themes);
            assert_eq!(run.notices().len(), before);
            for (line, went, said) in [
                (
                    "/theme light",
                    Went::Theme("light"),
                    Notice::Wearing("light"),
                ),
                ("/theme Light", Went::Stay, Notice::UnknownPalette),
                ("/theme sentinel-889", Went::Stay, Notice::UnknownPalette),
            ] {
                assert_eq!(run.enter(line), went, "{line}");
                assert_eq!(run.notices().last(), Some(&(None, said)), "{line}");
            }
            assert_eq!(run.next(), None);
        }
        assert!(run.requests().is_empty());
        assert_eq!(run.desk.not_taken(), 0);
    }

    #[test]
    fn help_unknown_usage_and_empty_lines_are_answered_by_the_desk() {
        let mut run = Run::open(&["hobi"], Some("hobi"));
        for (line, said) in [
            ("/help", Some(Notice::Help)),
            ("/frob the files", Some(Notice::UnknownCommand)),
            ("/stop two", Some(Notice::Usage(Command::Stop))),
            ("@", Some(Notice::Usage(Command::At))),
            ("@ tidy", Some(Notice::Usage(Command::At))),
            ("", None),
            (" \n ", None),
        ] {
            let before = run.notices().len();
            assert_eq!(run.enter(line), Went::Stay, "{line:?}");
            assert_eq!(run.next(), None, "{line:?}");
            let now: Vec<_> = run.notices()[before..].to_vec();
            assert_eq!(
                now,
                said.into_iter().map(|n| (None, n)).collect::<Vec<_>>(),
                "{line:?}"
            );
        }
        assert!(run.requests().is_empty());
        assert_eq!(run.desk.not_taken(), 0);
    }

    #[test]
    fn unsent_and_steering_count_every_agent_and_the_stop_of_all_work() {
        let entries = [
            entry("hobi", AgentStanding::Enrolled),
            entry("jin", AgentStanding::Contained),
        ];
        let mut run = Run::new(&entries, 0, Some("hobi"));
        for line in [
            "one",
            "@hobi two",
            "/stop all",
            "/list",
            "@jin x",
            "@nobody x",
        ] {
            run.enter(line);
        }
        assert_eq!(run.desk.unsent(), 3);
        assert_eq!(
            run.desk.not_taken(),
            2,
            "one refused by jin's book, one by the desk"
        );
        assert!(!run.desk.in_flight() && !run.desk.steering_in_flight());
        let mut steering = Vec::new();
        while let Some(call) = run.next() {
            steering.push((run.desk.steering_in_flight(), run.desk.unsent()));
            let answer = match call {
                Got::StopAll => Err(Failure::Unreachable { maybe_sent: false }),
                Got::List(_) => Ok(Answer::Tasks(vec![])),
                _ => Ok(Answer::Submitted(view(1, TaskState::Queued), vec![])),
            };
            run.answer(answer);
        }
        assert_eq!(steering, [(true, 2), (true, 1), (true, 0), (false, 0)]);
        assert_eq!(run.desk.not_taken(), 3, "the stop of all work was not sent");
    }

    #[test]
    fn the_boards_unseen_count_is_said_unless_it_is_none() {
        let mut run = Run::open(&["hobi"], None);
        run.desk.unseen(BoardUnseen::Exact(0), &mut run.conv);
        assert!(run.notices().is_empty());
        run.desk.unseen(BoardUnseen::Exact(2), &mut run.conv);
        assert_eq!(
            run.notices(),
            [(None, Notice::BoardUnseen(BoardUnseen::Exact(2)))]
        );
    }

    #[test]
    fn the_desks_debug_shows_counts_and_no_name() {
        let run = Run::open(&["SENTINEL"], Some("SENTINEL"));
        let debug = format!("{:?}", run.desk);
        assert!(!debug.contains("SENTINEL"), "{debug}");
        assert!(debug.contains("agents: 1"), "{debug}");
    }

    use alloc::boxed::Box;
    use alloc::collections::{BTreeMap, BTreeSet};
    use maknae_proto::{SecretText, TaskClose, TaskPage, TaskReportPage, TaskReportView};

    const MINUTE: u64 = 60_000;

    /// What the model does with one call: answer it, apply it and lose the
    /// answer, refuse it, apply it and still refuse it, or never receive it.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Fault {
        None,
        Lose,
        Refuse,
        Applied,
        Down,
    }

    /// A call, to compare and count; the agent is its `Who`.
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Sig {
        Agents,
        StopAll,
        List(u16),
        Poll(u16, Option<u64>),
        Collect(u16, Option<u64>, Option<TaskRef>),
        Typed(u16),
    }

    fn sig(call: &Call) -> Sig {
        match call {
            Call::Agents => Sig::Agents,
            Call::StopAll => Sig::StopAll,
            Call::Agent(who, Op::ListAll) => Sig::List(who.0),
            Call::Agent(who, Op::Poll { after }) => {
                Sig::Poll(who.0, after.as_ref().map(TaskCursor::seq))
            }
            Call::Agent(who, Op::Collect { after, task }) => {
                Sig::Collect(who.0, after.as_ref().map(TaskCursor::seq), task.clone())
            }
            Call::Agent(who, _) => Sig::Typed(who.0),
        }
    }

    fn inbox_of(who: Who) -> Sig {
        Sig::Collect(who.0, None, None)
    }

    fn read_of(who: Who, task: &TaskRef) -> Sig {
        Sig::Collect(who.0, None, Some(task.clone()))
    }

    fn is_ack(sig: &Sig) -> bool {
        matches!(sig, Sig::Collect(_, Some(_), _))
    }

    struct MTask {
        agent: usize,
        task: TaskRef,
        tseq: u64,
        state: TaskState,
        close: Option<TaskClose>,
        rseq: Option<u64>,
        text: String,
        held_from: Option<TaskState>,
    }

    /// A report the model removed: whose, which task, and its text (`None` for a close).
    struct Gone {
        agent: usize,
        task: TaskRef,
        text: Option<String>,
    }

    /// One person's records at the kernel, collected as `task.collect` does:
    /// one report ordinal across every agent, a cursor removes the reports up
    /// to it that the collect reaches, held ones skipped, and a collect returns
    /// the oldest page whatever its cursor.
    struct Model {
        agents: Vec<(String, AgentStanding, bool)>,
        undecided: u32,
        tasks: Vec<MTask>,
        tseq: u64,
        rseq: u64,
        ids: u32,
        page: usize,
        pad: usize,
    }

    impl Model {
        fn new(names: &[&str]) -> Model {
            Model {
                agents: names
                    .iter()
                    .map(|name| ((*name).into(), AgentStanding::Enrolled, true))
                    .collect(),
                undecided: 0,
                tasks: Vec::new(),
                tseq: 0,
                rseq: 0,
                ids: 0,
                page: 16,
                pad: 0,
            }
        }

        fn at(&self, task: &TaskRef) -> usize {
            self.tasks.iter().position(|t| t.task == *task).unwrap()
        }

        fn view(&self, t: &MTask) -> TaskView {
            TaskView {
                task: t.task.clone(),
                agent: self.agents[t.agent].0.clone(),
                state: t.state,
                close: t.close,
                submitted_secs: 0,
                elapsed_secs: 0,
                actions: 0,
                last_action_secs: None,
                cursor: TaskCursor::from_seq(t.tseq),
                bindings: vec![],
                reach: vec![],
            }
        }

        /// A task given to `agent`, here or by another session.
        fn give(&mut self, agent: usize, state: TaskState) -> TaskRef {
            self.ids += 1;
            self.tseq += 1;
            let mut id = [0xA5; 16];
            id[..4].copy_from_slice(&self.ids.to_le_bytes());
            let task = TaskRef::from_id(&TaskId(id));
            self.tasks.push(MTask {
                agent,
                task: task.clone(),
                tseq: self.tseq,
                state: TaskState::Queued,
                close: None,
                rseq: None,
                text: String::new(),
                held_from: None,
            });
            match state {
                TaskState::Queued => {}
                TaskState::Working => self.work(&task),
                TaskState::Reported => {
                    self.report(&task);
                }
                TaskState::Held => {
                    self.work(&task);
                    self.hold(&task);
                }
                TaskState::Closed => self.close(&task, TaskClose::Stopped),
            }
            task
        }

        fn work(&mut self, task: &TaskRef) {
            let at = self.at(task);
            self.tasks[at].state = TaskState::Working;
        }

        fn issue(&mut self, at: usize) {
            self.rseq += 1;
            let t = &mut self.tasks[at];
            t.rseq = Some(self.rseq);
            t.text = match t.close {
                Some(_) => String::new(),
                None => format!("r{}{}", self.rseq, ".".repeat(self.pad)),
            };
        }

        /// The task reports; its text is unique to its report ordinal.
        fn report(&mut self, task: &TaskRef) -> String {
            let at = self.at(task);
            self.tasks[at].state = TaskState::Reported;
            self.issue(at);
            self.tasks[at].text.clone()
        }

        fn close(&mut self, task: &TaskRef, close: TaskClose) {
            let at = self.at(task);
            self.tasks[at].state = TaskState::Closed;
            self.tasks[at].close = Some(close);
            self.issue(at);
        }

        fn hold(&mut self, task: &TaskRef) {
            let at = self.at(task);
            let t = &mut self.tasks[at];
            t.held_from = Some(t.state);
            t.state = TaskState::Held;
        }

        /// As the kernel releases: a working task is queued again, and a report
        /// gets a new ordinal.
        fn release(&mut self, task: &TaskRef) {
            let at = self.at(task);
            let from = self.tasks[at].held_from.take().unwrap();
            self.tasks[at].state = match from {
                TaskState::Working => TaskState::Queued,
                other => other,
            };
            if self.tasks[at].rseq.is_some() {
                self.issue(at);
            }
        }

        /// Another session of the person collects `task`'s report.
        fn collected_elsewhere(&mut self, task: &TaskRef) {
            let at = self.at(task);
            self.tasks.remove(at);
        }

        fn collectable(t: &MTask) -> bool {
            t.rseq.is_some() && t.state != TaskState::Held
        }

        fn waiting(&self, agent: usize) -> u32 {
            let n = self
                .tasks
                .iter()
                .filter(|t| t.agent == agent && Model::collectable(t))
                .count();
            u32::try_from(n).unwrap()
        }

        fn reports_left(&self) -> Vec<String> {
            self.tasks
                .iter()
                .filter(|t| Model::collectable(t))
                .map(|t| format!("{}:{}", self.agents[t.agent].0, t.rseq.unwrap()))
                .collect()
        }

        fn roster(&self) -> (Vec<AgentEntry>, u32) {
            let entries = self
                .agents
                .iter()
                .enumerate()
                .filter(|(_, (_, _, listed))| *listed)
                .map(|(at, (name, standing, _))| AgentEntry {
                    agent: name.clone(),
                    standing: *standing,
                    waiting: self.waiting(at),
                    board: false,
                })
                .collect();
            (entries, self.undecided)
        }

        fn answer(
            &mut self,
            call: &Call,
            fault: Fault,
            gone: &mut Vec<Gone>,
        ) -> Result<Answer, Failure> {
            match fault {
                Fault::Refuse => return Err(REFUSED),
                Fault::Down => return Err(Failure::Unreachable { maybe_sent: false }),
                Fault::None | Fault::Lose | Fault::Applied => {}
            }
            let answer = self.apply(call, gone);
            match fault {
                Fault::Lose => Err(Failure::Unreachable { maybe_sent: true }),
                Fault::Applied => Err(REFUSED),
                _ => answer,
            }
        }

        fn apply(&mut self, call: &Call, gone: &mut Vec<Gone>) -> Result<Answer, Failure> {
            let (who, op) = match call {
                Call::Agents => {
                    let (entries, undecided) = self.roster();
                    return Ok(Answer::Agents { entries, undecided });
                }
                Call::StopAll => {
                    let open: Vec<TaskRef> = self
                        .tasks
                        .iter()
                        .filter(|t| matches!(t.state, TaskState::Queued | TaskState::Working))
                        .map(|t| t.task.clone())
                        .collect();
                    for task in &open {
                        self.close(task, TaskClose::Stopped);
                    }
                    return Ok(Answer::StoppedAll(StoppedAllView {
                        stopped: u32::try_from(open.len()).unwrap(),
                        dropped: 0,
                        aborted: 0,
                        applied: true,
                    }));
                }
                Call::Agent(who, op) => (usize::from(who.0), op),
            };
            let found = |model: &Model, task: &TaskRef| {
                model
                    .tasks
                    .iter()
                    .position(|t| t.task == *task && t.agent == who)
            };
            match op {
                Op::ListAll => Ok(Answer::Tasks(self.views(who, None, usize::MAX).0)),
                Op::Poll { after } => {
                    let (entries, next) =
                        self.views(who, after.as_ref().map(TaskCursor::seq), self.page);
                    Ok(Answer::Page(TaskPage {
                        entries,
                        next: next.map(TaskCursor::from_seq),
                    }))
                }
                Op::Collect { after, task } => {
                    let reaches =
                        |t: &MTask| t.agent == who && task.as_ref().is_none_or(|x| *x == t.task);
                    if let Some(upto) = after.as_ref().map(TaskCursor::seq) {
                        if upto > self.rseq {
                            return Err(REFUSED);
                        }
                        let (out, kept): (Vec<MTask>, Vec<MTask>) =
                            core::mem::take(&mut self.tasks).into_iter().partition(|t| {
                                reaches(t)
                                    && t.state != TaskState::Held
                                    && t.rseq.is_some_and(|r| r <= upto)
                            });
                        self.tasks = kept;
                        gone.extend(out.into_iter().map(|t| Gone {
                            agent: t.agent,
                            task: t.task,
                            text: t.close.is_none().then_some(t.text),
                        }));
                    }
                    let mut mine: Vec<&MTask> = self
                        .tasks
                        .iter()
                        .filter(|t| reaches(t) && Model::collectable(t))
                        .collect();
                    mine.sort_by_key(|t| t.rseq);
                    let more = mine.len() > self.page;
                    mine.truncate(self.page);
                    let next = more
                        .then(|| mine.last().map(|t| TaskCursor::from_seq(t.rseq.unwrap())))
                        .flatten();
                    let entries = mine
                        .iter()
                        .map(|t| TaskReportView {
                            task: t.task.clone(),
                            agent: self.agents[t.agent].0.clone(),
                            close: t.close,
                            text: SecretText::from(Zeroizing::new(t.text.clone())),
                            at_secs: 0,
                            cursor: TaskCursor::from_seq(t.rseq.unwrap()),
                        })
                        .collect();
                    Ok(Answer::Reports(TaskReportPage { entries, next }))
                }
                Op::Submit { .. } => {
                    let task = self.give(who, TaskState::Queued);
                    let view = self.view(&self.tasks[self.at(&task)]);
                    Ok(Answer::Submitted(view, vec![]))
                }
                Op::Add { task, .. } | Op::Status { task } => match found(self, task) {
                    Some(at) => Ok(Answer::View(self.view(&self.tasks[at]))),
                    None => Err(REFUSED),
                },
                Op::Stop { task } => {
                    let Some(at) = found(self, task) else {
                        return Err(REFUSED);
                    };
                    if matches!(self.tasks[at].state, TaskState::Queued | TaskState::Working) {
                        self.close(task, TaskClose::Stopped);
                    }
                    Ok(Answer::View(self.view(&self.tasks[self.at(task)])))
                }
                Op::Drop { task } => {
                    let Some(at) = found(self, task) else {
                        return Err(REFUSED);
                    };
                    if self.tasks[at].state != TaskState::Queued {
                        return Err(Failure::Refused {
                            outcome_unknown: false,
                        });
                    }
                    let mut view = self.view(&self.tasks[at]);
                    view.state = TaskState::Closed;
                    view.close = Some(TaskClose::Dropped);
                    self.tasks.remove(at);
                    Ok(Answer::View(view))
                }
                Op::StopAll => panic!("a desk sends Call::StopAll"),
            }
        }

        /// The agent's records after submission ordinal `after`, a page of `page`.
        fn views(
            &self,
            agent: usize,
            after: Option<u64>,
            page: usize,
        ) -> (Vec<TaskView>, Option<u64>) {
            let mut all: Vec<&MTask> = self
                .tasks
                .iter()
                .filter(|t| t.agent == agent && after.is_none_or(|a| t.tseq > a))
                .collect();
            all.sort_by_key(|t| t.tseq);
            let more = all.len() > page;
            all.truncate(page);
            let next = more.then(|| all.last().map(|t| t.tseq)).flatten();
            (all.iter().map(|t| self.view(t)).collect(), next)
        }
    }

    /// A desk wired to the model. Every call it makes is checked: one verb in
    /// flight, no report removed before its entry was seen, no report shown
    /// twice, and no call made again at the same instant unless an answer or
    /// a typed line explains it.
    struct World {
        desk: Desk,
        conv: Conversation,
        now: u64,
        model: Model,
        fault: Box<dyn FnMut(&Sig) -> Fault>,
        calls: Vec<(u64, Sig)>,
        shown: BTreeMap<String, (u64, bool)>,
        closes: BTreeMap<(u16, u32), (u64, bool)>,
        last: BTreeMap<Sig, (u64, bool, u64)>,
        epoch: u64,
        removed: Vec<Gone>,
        /// Every report this session was given, by task and cursor.
        received: BTreeSet<(TaskRef, u64)>,
        /// The `/inbox` lines entered, and the agent lists answered for them.
        inboxes: (usize, usize),
    }

    impl World {
        fn open(model: Model, address: Option<&str>, conv: Conversation) -> World {
            let (entries, undecided) = model.roster();
            World {
                desk: Desk::new(&entries, undecided, address),
                conv,
                now: 0,
                model,
                fault: Box::new(|_| Fault::None),
                calls: Vec::new(),
                shown: BTreeMap::new(),
                closes: BTreeMap::new(),
                last: BTreeMap::new(),
                epoch: 0,
                removed: Vec::new(),
                received: BTreeSet::new(),
                inboxes: (0, 0),
            }
        }

        fn of(names: &[&str]) -> World {
            World::open(
                Model::new(names),
                Some(names[0]),
                Conversation::new(1 << 20, 4096),
            )
        }

        fn enter(&mut self, line: &str) -> Went {
            self.epoch += 1;
            self.inboxes.0 += usize::from(line == "/inbox");
            let aim = self.desk.aim(line);
            let turns = self.desk.turns.len();
            let books: Vec<usize> = self.desk.rows.iter().map(|row| row.book.queued()).collect();
            let went = self
                .desk
                .enter(Zeroizing::new(line.into()), self.now, &mut self.conv);
            let queued: Vec<Turn> = self.desk.turns.iter().skip(turns).copied().collect();
            let grew: Vec<Who> = self
                .desk
                .rows
                .iter()
                .zip(books)
                .zip(0u16..)
                .filter(|((row, before), _)| row.book.queued() > *before)
                .map(|(_, who)| Who(who))
                .collect();
            let case = (line, aim, &queued, &grew);
            match aim {
                Aim::To(who) => {
                    assert!(queued.iter().all(|t| *t == Turn::Agent(who)), "{case:?}");
                    assert!(grew.iter().all(|w| *w == who), "{case:?}");
                }
                Aim::All => {
                    assert!(
                        queued.iter().all(|t| *t == Turn::StopAll) && queued.len() <= 1,
                        "{case:?}"
                    );
                    assert!(grew.is_empty(), "{case:?}");
                }
                Aim::Nobody | Aim::Unknown => {
                    assert!(queued.is_empty() && grew.is_empty(), "{case:?}");
                }
                Aim::Command => {
                    let reads: &[Turn] = if line == "/inbox" {
                        &[Turn::Inbox]
                    } else {
                        &[]
                    };
                    assert!(queued.is_empty() || queued == reads, "{case:?}");
                    assert!(grew.is_empty(), "{case:?}");
                }
            }
            self.observe();
            went
        }

        fn pump(&mut self) {
            let mut n = 0;
            while let Some(call) = self.desk.next_op(self.now, &self.conv) {
                n += 1;
                assert!(n < 100_000, "no end to the calls at {}", self.now);
                assert!(self.desk.in_flight());
                assert!(
                    self.desk.next_op(self.now, &self.conv).is_none(),
                    "one verb in flight"
                );
                let sig = sig(&call);
                let typed = matches!(self.desk.flight, Some(Flight::Typed(_)));
                self.unexplained(&sig);
                let fault = (self.fault)(&sig);
                let mut gone = Vec::new();
                let answer = self.model.answer(&call, fault, &mut gone);
                for g in &gone {
                    self.seen_before_removed(g);
                }
                self.removed.extend(gone);
                let ok = answer.is_ok();
                if let Ok(Answer::Reports(page)) = &answer {
                    for e in &page.entries {
                        self.received.insert((e.task.clone(), e.cursor.seq()));
                    }
                }
                let inbox = (self.desk.flight == Some(Flight::Typed(Turn::Inbox)))
                    .then(|| self.inbox_answer(answer.as_ref().err()));
                let answered = self.desk.answers.len();
                self.calls.push((self.now, sig.clone()));
                self.desk.done(answer, self.now, &mut self.conv);
                if let Some(want) = &inbox {
                    self.inboxes.1 += 1;
                    assert_eq!(self.desk.answers[answered..], *want, "the answer to /inbox");
                }
                assert_eq!(
                    self.desk.answers.len() - answered,
                    inbox.as_ref().map_or(0, Vec::len),
                    "an /inbox answered later"
                );
                self.last.insert(sig, (self.now, ok, self.epoch));
                if typed {
                    self.epoch += 1;
                }
                if self.desk.roster_soon {
                    self.last.remove(&Sig::Agents);
                }
                self.observe();
            }
        }

        fn unexplained(&self, sig: &Sig) {
            if matches!(sig, Sig::Typed(_) | Sig::StopAll) {
                return;
            }
            if let Some((at, ok, epoch)) = self.last.get(sig) {
                if *at == self.now && *epoch == self.epoch {
                    assert!(
                        *ok && matches!(sig, Sig::Agents | Sig::Collect(_, None, None)),
                        "{sig:?} again at {} and nothing explains it, after {:?}",
                        self.now,
                        &self.calls[self.calls.len().saturating_sub(6)..]
                    );
                }
            }
        }

        /// What `/inbox` answers from the agent list the model just gave, or
        /// failed to give: "no reports" only while the kernel holds none for a
        /// listed agent, this session's own included.
        fn inbox_answer(&self, failed: Option<&Failure>) -> Vec<Notice> {
            if let Some(e) = failed {
                return vec![Notice::ReadFailed(e.clone())];
            }
            let (entries, undecided) = self.model.roster();
            let waiting: u32 = entries.iter().map(|e| e.waiting).sum();
            let reading = (waiting > 0).then_some(Notice::InboxReading(waiting));
            if undecided > 0 {
                return [Notice::InboxIncomplete]
                    .into_iter()
                    .chain(reading)
                    .collect();
            }
            let held = self.model.tasks.iter().any(|t| {
                Model::collectable(t)
                    && entries
                        .iter()
                        .any(|e| e.agent == self.model.agents[t.agent].0)
            });
            assert_eq!(held, waiting > 0);
            vec![reading.unwrap_or(Notice::NoReports)]
        }

        fn seen_before_removed(&self, g: &Gone) {
            match &g.text {
                Some(text) => assert_eq!(
                    self.shown.get(text).map(|(_, seen)| *seen),
                    Some(true),
                    "the report {:.8} left the kernel before it was seen",
                    text
                ),
                None => {
                    let who = u16::try_from(g.agent).unwrap();
                    let number = self.desk.rows[g.agent].book.number_for(&g.task);
                    let seen = number.and_then(|n| self.closes.get(&(who, n)));
                    assert_eq!(
                        seen.map(|(_, seen)| *seen),
                        Some(true),
                        "a close of {who}'s #{number:?} left the kernel before it was seen"
                    );
                }
            }
        }

        /// Records each report and close in the conversation; one shown in two
        /// entries is shown twice.
        fn observe(&mut self) {
            let mut at = self.conv.first();
            while let Some(id) = at {
                let seen = self.conv.is_seen(id) == Some(true);
                match self.conv.body(id) {
                    Some(Body::Report { .. }) => {
                        let mut text = Text(String::new());
                        self.conv.read(id, 0, &mut text);
                        let entry = self.shown.entry(text.0).or_insert((id.get(), false));
                        assert_eq!(entry.0, id.get(), "a report shown twice");
                        entry.1 |= seen;
                    }
                    Some(Body::Closed { task, .. }) => {
                        let who = self.conv.who(id).unwrap().0;
                        let entry = self.closes.entry((who, task)).or_insert((id.get(), false));
                        assert_eq!(entry.0, id.get(), "#{task}'s close shown twice");
                        entry.1 |= seen;
                    }
                    _ => {}
                }
                at = self.conv.next(id);
            }
        }

        fn draw(&mut self) {
            if let (Some(first), Some(last)) = (self.conv.first(), self.conv.last()) {
                self.conv.seen(first, last);
            }
            self.observe();
        }

        fn tick(&mut self) -> bool {
            let changed = self.desk.tick(self.now, &mut self.conv);
            self.observe();
            changed
        }

        fn wait(&mut self, ms: u64) {
            self.now += ms;
            self.tick();
            self.pump();
        }

        /// Every `step` ms until `until`, pumping, and drawing each time when `draw`.
        fn run(&mut self, until: u64, step: u64, draw: bool) {
            self.pump();
            while self.now + step <= until {
                if draw {
                    self.draw();
                }
                self.wait(step);
            }
        }

        fn since(&self, from: u64) -> Vec<Sig> {
            self.calls
                .iter()
                .filter(|(at, _)| *at >= from)
                .map(|(_, sig)| sig.clone())
                .collect()
        }

        fn times(&self, want: &Sig) -> Vec<u64> {
            self.calls
                .iter()
                .filter(|(_, sig)| sig == want)
                .map(|(at, _)| *at)
                .collect()
        }

        fn notices(&self) -> Vec<(Option<Who>, Notice)> {
            let mut out = Vec::new();
            let mut at = self.conv.first();
            while let Some(id) = at {
                if let Some(Body::Notice(notice)) = self.conv.body(id) {
                    out.push((self.conv.who(id), notice));
                }
                at = self.conv.next(id);
            }
            out
        }

        fn reports(&self) -> Vec<(Option<Who>, Body)> {
            let mut out = Vec::new();
            let mut at = self.conv.first();
            while let Some(id) = at {
                if let Some(body @ (Body::Report { .. } | Body::Closed { .. })) = self.conv.body(id)
                {
                    out.push((self.conv.who(id), body));
                }
                at = self.conv.next(id);
            }
            out
        }

        fn first_report(&self) -> EntryId {
            let mut at = self.conv.first();
            while let Some(id) = at {
                if matches!(self.conv.body(id), Some(Body::Report { .. })) {
                    return id;
                }
                at = self.conv.next(id);
            }
            panic!("no report in the conversation");
        }

        fn number(&self, who: Who, task: &TaskRef) -> u32 {
            self.desk.rows[usize::from(who.0)]
                .book
                .number_for(task)
                .unwrap()
        }

        /// The task `line` gave `who` here.
        fn given(&mut self, line: &str) -> TaskRef {
            let before = self.model.tasks.len();
            self.enter(line);
            self.pump();
            assert_eq!(self.model.tasks.len(), before + 1, "{line:?} gave no task");
            self.model.tasks.last().unwrap().task.clone()
        }
    }

    fn polls_of(world: &World, who: Who) -> Vec<u64> {
        world
            .calls
            .iter()
            .filter(|(_, sig)| matches!(sig, Sig::Poll(w, _) if *w == who.0))
            .map(|(at, _)| *at)
            .collect()
    }

    fn names(n: usize) -> Vec<String> {
        (0..n).map(|k| format!("a{k}")).collect()
    }

    fn world_of(names: &[String], busy: bool) -> World {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut model = Model::new(&refs);
        if busy {
            for agent in 0..names.len() {
                model.give(agent, TaskState::Working);
            }
        }
        World::open(model, None, Conversation::new(1 << 20, 4096))
    }

    #[test]
    fn over_any_run_no_report_leaves_the_model_before_its_entry_was_seen() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.model.report(&mine);
        world.run(30_000, 250, false);
        assert!(world.removed.is_empty(), "nothing was seen");
        world.draw();
        world.wait(0);
        assert_eq!(world.removed.len(), 1);

        let mut model = Model::new(&["hobi", "jin"]);
        model.page = 2;
        for agent in [0, 0, 1, 0, 1] {
            model.give(agent, TaskState::Reported);
        }
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        world.enter("/inbox");
        world.run(10_000, 250, false);
        assert!(world.removed.is_empty());
        let last = world.conv.last().unwrap();
        world.conv.seen(last, last);
        world.observe();
        world.run(world.now + 10_000, 250, false);
        assert_eq!(world.removed.len(), 1, "only the one seen, out of order");
        let mut lost = true;
        world.fault = Box::new(move |sig| match sig {
            sig if is_ack(sig) && lost => {
                lost = false;
                Fault::Lose
            }
            _ => Fault::None,
        });
        world.run(world.now + MINUTE, 250, true);
        assert!(
            world.model.reports_left().is_empty(),
            "{:?}",
            world.model.reports_left()
        );

        let mut model = Model::new(&["hobi"]);
        model.page = 2;
        for _ in 0..3 {
            model.give(0, TaskState::Reported);
        }
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        world.enter("/inbox");
        world.pump();
        let first = world.first_report();
        world.conv.seen(first, first);
        world.observe();
        world.pump();
        assert_eq!(world.enter("/bye"), Went::Leave);
        assert_eq!(
            world.removed.len(),
            1,
            "leaving midway removes only what was seen"
        );
        assert_eq!(world.model.reports_left().len(), 2);
    }

    fn quiet_minute(n: usize) -> World {
        let mut world = world_of(&names(n), false);
        world.pump();
        world.run(MINUTE, 100, true);
        world
    }

    #[test]
    fn idle_the_only_verb_is_the_agent_list_every_five_seconds() {
        for n in [1, 5, 50] {
            let world = quiet_minute(n);
            let after: Vec<Sig> = world.since(1);
            assert_eq!(after.len(), 12, "{n}: {after:?}");
            assert!(after.iter().all(|s| *s == Sig::Agents), "{n}: {after:?}");
            let times = world.times(&Sig::Agents);
            assert_eq!(times[0], ROSTER_EVERY_MS, "{n}");
            assert!(
                times.windows(2).all(|w| w[1] - w[0] == ROSTER_EVERY_MS),
                "{n}: {times:?}"
            );
        }
    }

    #[test]
    fn each_agents_tasks_are_listed_once_at_the_start() {
        for n in [1, 5, 50] {
            let world = quiet_minute(n);
            let at_start = world.since(0);
            let lists: Vec<&Sig> = at_start
                .iter()
                .filter(|s| matches!(s, Sig::List(_)))
                .collect();
            assert_eq!(lists.len(), n, "{n}");
            for k in 0..n {
                let k = u16::try_from(k).unwrap();
                assert_eq!(world.times(&Sig::List(k)), [0], "{n}: a{k}");
            }
        }
    }

    #[test]
    fn a_typed_request_goes_before_any_waiting_read() {
        let names = names(50);
        let mut world = world_of(&names, false);
        world.enter("@a7 tidy");
        world.pump();
        assert_eq!(world.calls[0].1, Sig::Typed(7));
        let mut world = world_of(&names, false);
        for _ in 0..3 {
            let call = world.desk.next_op(0, &world.conv).unwrap();
            let answer = world.model.answer(&call, Fault::None, &mut Vec::new());
            world.desk.done(answer, 0, &mut world.conv);
        }
        world.enter("@a40 tidy");
        assert!(matches!(
            world.desk.next_op(0, &world.conv),
            Some(Call::Agent(Who(40), Op::Submit { .. }))
        ));
    }

    #[test]
    fn five_busy_agents_are_each_polled_every_second() {
        let mut world = world_of(&names(5), true);
        world.run(20_000, 50, true);
        for k in 0..5u16 {
            let polls = polls_of(&world, Who(k));
            assert!(polls.len() >= 19, "a{k}: {polls:?}");
            assert!(
                polls
                    .windows(2)
                    .all(|w| (1_000..=1_050).contains(&(w[1] - w[0]))),
                "a{k}: {polls:?}"
            );
        }
    }

    #[test]
    fn fifty_busy_agents_are_polled_five_a_second_and_each_within_eleven_seconds() {
        let mut world = world_of(&names(50), true);
        world.run(MINUTE, 50, true);
        let all: Vec<u64> = world
            .calls
            .iter()
            .filter(|(_, sig)| matches!(sig, Sig::Poll(..)))
            .map(|(at, _)| *at)
            .collect();
        assert!(
            all.windows(2).all(|w| w[1] - w[0] >= POLL_GAP_MS),
            "{all:?}"
        );
        assert!(all.len() >= 290, "{}", all.len());
        for k in 0..50u16 {
            let polls = polls_of(&world, Who(k));
            assert!(polls[0] <= 11_000, "a{k}: {polls:?}");
            assert!(
                polls.windows(2).all(|w| w[1] - w[0] <= 11_000),
                "a{k}: {polls:?}"
            );
        }
    }

    #[test]
    fn an_acknowledgement_is_not_held_back_by_the_poll_gap() {
        let mut world = world_of(&names(3), true);
        world.desk.addressed = Some(Who(0));
        world.pump();
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.model.report(&mine);
        world.run(5_000, 50, false);
        assert_eq!(world.reports().len(), 1, "read and placed");
        let polled = |world: &World| matches!(world.calls.last(), Some((at, Sig::Poll(..))) if *at == world.now);
        for _ in 0..100 {
            if polled(&world) {
                break;
            }
            world.wait(50);
        }
        assert!(
            polled(&world),
            "{:?}",
            &world.calls[world.calls.len() - 6..]
        );
        world.draw();
        let from = world.calls.len();
        world.pump();
        assert!(is_ack(&world.calls[from].1), "{:?}", &world.calls[from..]);
        assert_eq!(world.calls[from].0, world.now, "within the poll gap");
    }

    #[test]
    fn while_the_kernel_is_unreachable_only_the_agent_list_is_retried_once_a_second() {
        let mut world = world_of(&names(3), true);
        world.run(3_000, 50, true);
        world.fault = Box::new(|_| Fault::Down);
        world.wait(1_000);
        assert_eq!(world.desk.link(), Link::Unreachable);
        assert!(world.desk.counts().stale);
        let down = world.now;
        world.run(down + 20_000, 50, true);
        let during = world.since(down + 1);
        assert!(during.iter().all(|s| *s == Sig::Agents), "{during:?}");
        let times: Vec<u64> = world
            .times(&Sig::Agents)
            .into_iter()
            .filter(|t| *t > down)
            .collect();
        assert!(
            times.windows(2).all(|w| w[1] - w[0] == ROSTER_RETRY_MS),
            "{times:?}"
        );
        assert!(times.len() >= 19, "{times:?}");
        world.fault = Box::new(|_| Fault::None);
        let up = world.now;
        world.run(up + 3_000, 50, true);
        assert_eq!(world.desk.link(), Link::Connected);
        assert!(!world.desk.counts().stale);
        assert!(world.since(up).iter().any(|s| matches!(s, Sig::Poll(..))));
    }

    #[test]
    fn a_second_report_read_waits_until_the_first_page_is_in_the_conversation() {
        let mut model = Model::new(&["hobi", "jin", "jimin"]);
        model.pad = 700;
        let mut world = World::open(model, Some("hobi"), Conversation::new(3 * 256, 256));
        world.pump();
        let one = world.given("one");
        let two = world.given("@jin two");
        let three = world.given("@jimin three");
        for task in [&one, &two, &three] {
            world.model.work(task);
            world.model.report(task);
        }
        world.run(3_000, 50, false);
        assert_eq!(world.reports().len(), 1, "one fits unseen");
        let waiting: usize = world
            .desk
            .rows
            .iter()
            .map(|row| row.book.reports_waiting())
            .sum();
        assert_eq!(waiting, 1, "one page outside the conversation");
        let reads: Vec<Sig> = world
            .since(0)
            .into_iter()
            .filter(|s| matches!(s, Sig::Collect(_, None, Some(_))))
            .collect();
        assert_eq!(reads.len(), 2, "no third read while one waits: {reads:?}");
        world.run(world.now + 10_000, 50, false);
        assert_eq!(
            world
                .since(0)
                .iter()
                .filter(|s| matches!(s, Sig::Collect(_, None, Some(_))))
                .count(),
            2
        );
        world.run(world.now + 10_000, 50, true);
        assert_eq!(world.shown.len(), 3);
        assert!(world.model.reports_left().is_empty());
    }

    #[test]
    fn the_inbox_count_leaves_out_what_this_session_holds_and_no_acknowledgement_changes_it() {
        let mut model = Model::new(&["hobi"]);
        model.give(0, TaskState::Reported);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        assert_eq!(world.desk.counts().inbox, 1);
        world.pump();
        world.fault = Box::new(|sig| match sig {
            Sig::Agents => Fault::Refuse,
            _ => Fault::None,
        });
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.model.report(&mine);
        world.run(4_000, 50, true);
        assert_eq!(
            world.removed.len(),
            1,
            "its report read, seen and acknowledged"
        );
        assert_eq!(world.desk.counts().inbox, 1);
        world.fault = Box::new(|_| Fault::None);
        world.run(world.now + ROSTER_EVERY_MS, 50, true);
        assert_eq!(world.desk.counts().inbox, 1);
        let from = world.reports().len();
        world.enter("/inbox");
        world.pump();
        assert_eq!(
            world.reports()[from..],
            [(
                Some(Who(0)),
                Body::Report {
                    task: 2,
                    away: true
                }
            )],
            "R0, from another session"
        );

        let mut model = Model::new(&["hobi"]);
        model.page = 3;
        for _ in 0..4 {
            model.give(0, TaskState::Reported);
        }
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        assert_eq!(world.desk.counts().inbox, 4);
        world.enter("/inbox");
        world.pump();
        assert_eq!(world.reports().len(), 3);
        assert_eq!(world.desk.counts().inbox, 1, "R4 at the kernel");
        world.run(ROSTER_EVERY_MS, 50, false);
        assert!(
            world.since(1).contains(&Sig::Agents),
            "a list read in between"
        );
        assert_eq!(world.desk.counts().inbox, 1);
        let first = world.first_report();
        world.conv.seen(first, first);
        world.observe();
        world.pump();
        assert_eq!(world.removed.len(), 1, "R1 acknowledged");
        assert_eq!(world.desk.counts().inbox, 1);

        let mut model = Model::new(&["hobi"]);
        model.page = 3;
        model.give(0, TaskState::Reported);
        model.give(0, TaskState::Reported);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        for _ in 0..3 {
            world.model.give(0, TaskState::Reported);
        }
        world.desk.rows[0].book.inbox();
        world.pump();
        assert_eq!(world.reports().len(), 3);
        assert_eq!(
            world.desk.counts().inbox,
            1,
            "a full page with more to follow"
        );
    }

    #[test]
    fn inbox_reads_the_agent_list_first_and_finds_a_report_that_arrived_since_the_last_one() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        assert_eq!(world.desk.counts().inbox, 0);
        world.model.give(1, TaskState::Reported);
        let from = world.calls.len();
        world.enter("/inbox");
        world.pump();
        let calls: Vec<Sig> = world.calls[from..].iter().map(|(_, s)| s.clone()).collect();
        assert_eq!(calls, [Sig::Agents, inbox_of(Who(1))]);
        assert_eq!(
            world.reports(),
            [(
                Some(Who(1)),
                Body::Report {
                    task: 1,
                    away: true
                }
            )]
        );
        assert!(!world.notices().iter().any(|(_, n)| *n == Notice::NoReports));
    }

    #[test]
    fn a_session_report_the_list_already_counted_leaves_the_news_at_the_next_list_which_is_asked_at_once(
    ) {
        let mut world = World::of(&["hobi"]);
        world.pump();
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.run(4_900, 50, true);
        world.model.report(&mine);
        world.now = ROSTER_EVERY_MS;
        let from = world.calls.len();
        let call = world.desk.next_op(world.now, &world.conv).unwrap();
        assert_eq!(sig(&call), Sig::Agents);
        let answer = world.model.answer(&call, Fault::None, &mut Vec::new());
        world.desk.done(answer, world.now, &mut world.conv);
        assert_eq!(world.desk.counts().inbox, 1, "counted before the book knew");
        world.pump();
        let calls: Vec<Sig> = world.calls[from..].iter().map(|(_, s)| s.clone()).collect();
        assert_eq!(
            calls[..2],
            [Sig::Poll(0, Some(0)), Sig::Agents],
            "{calls:?}"
        );
        assert_eq!(world.desk.counts().inbox, 0);
        assert!(world.calls[from..]
            .iter()
            .all(|(at, _)| *at == ROSTER_EVERY_MS));
    }

    #[test]
    fn inbox_over_an_incomplete_list_never_says_no_reports_are_waiting() {
        for reports in [0, 2] {
            let mut model = Model::new(&["hobi", "jin"]);
            model.undecided = 1;
            for _ in 0..reports {
                model.give(0, TaskState::Reported);
            }
            let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
            world.pump();
            world.enter("/inbox");
            world.pump();
            let said: Vec<Notice> = world.notices().into_iter().map(|(_, n)| n).collect();
            assert!(
                said.contains(&Notice::InboxIncomplete),
                "{reports}: {said:?}"
            );
            assert!(!said.contains(&Notice::NoReports), "{reports}: {said:?}");
            assert_eq!(
                world.reports().len(),
                reports,
                "the agents that could be read are"
            );
        }
    }

    #[test]
    fn inbox_names_unseen_board_posts_after_the_reports() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        world.desk.unseen(BoardUnseen::Exact(3), &mut world.conv);
        world.enter("/inbox");
        world.pump();
        let said: Vec<Notice> = world.notices().into_iter().map(|(_, n)| n).collect();
        let board = Notice::BoardUnseen(BoardUnseen::Exact(3));
        assert_eq!(said, [board.clone(), Notice::NoReports, board]);
        world.desk.unseen(BoardUnseen::Exact(0), &mut world.conv);
        world.enter("/inbox");
        world.pump();
        assert_eq!(world.notices().last(), Some(&(None, Notice::NoReports)));
    }

    #[test]
    fn the_task_count_is_unknown_until_every_listed_agent_was_read() {
        let mut model = Model::new(&["hobi", "jin"]);
        model.give(0, TaskState::Working);
        model.give(1, TaskState::Held);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        assert_eq!(world.desk.counts().open, None);
        world.fault = Box::new(|sig| match sig {
            Sig::List(1) => Fault::Refuse,
            _ => Fault::None,
        });
        world.run(4_000, 100, true);
        assert_eq!(world.desk.counts().open, None, "jin's tasks not read");
        assert_eq!(world.desk.counts().held, 0);
        world.desk.rows[1].listed = false;
        assert_eq!(
            world.desk.counts().open,
            Some(1),
            "only listed agents must be read"
        );
        world.desk.rows[1].listed = true;
        world.fault = Box::new(|_| Fault::None);
        world.run(6_000, 100, true);
        let counts = world.desk.counts();
        assert_eq!((counts.open, counts.held), (Some(2), 1));
    }

    #[test]
    fn the_agent_count_is_unknown_while_the_list_is_incomplete() {
        let mut model = Model::new(&["hobi", "jin", "jimin"]);
        model.agents[2].1 = AgentStanding::Contained;
        model.undecided = 1;
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        assert_eq!(world.desk.counts().agents, None);
        world.model.undecided = 0;
        world.model.agents[1].1 = AgentStanding::Undecided;
        world.run(ROSTER_EVERY_MS, 100, true);
        assert_eq!(world.desk.counts().agents, None, "an undecided entry");
        world.model.agents[1].1 = AgentStanding::Enrolled;
        world.run(2 * ROSTER_EVERY_MS, 100, true);
        assert_eq!(world.desk.counts().agents, Some(2), "the enrolled ones");
    }

    #[test]
    fn a_failed_agent_list_marks_the_counts_stale() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        assert!(!world.desk.counts().stale);
        world.fault = Box::new(|sig| match sig {
            Sig::Agents => Fault::Refuse,
            _ => Fault::None,
        });
        world.run(ROSTER_EVERY_MS, 100, true);
        let said = world.notices();
        assert!(world.desk.counts().stale);
        assert_eq!(world.desk.link(), Link::Connected, "a refusal is an answer");
        world.run(2 * ROSTER_EVERY_MS - 100, 100, true);
        assert_eq!(
            world.times(&Sig::Agents),
            [ROSTER_EVERY_MS],
            "retried on schedule"
        );
        world.fault = Box::new(|_| Fault::None);
        world.run(2 * ROSTER_EVERY_MS, 100, true);
        assert!(!world.desk.counts().stale);
        assert_eq!(world.notices(), said, "nothing is said");
    }

    #[test]
    fn an_agent_that_leaves_the_list_keeps_its_numbers_and_loses_the_address() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        let mine = world.given("tidy");
        world.model.agents[0].2 = false;
        world.run(ROSTER_EVERY_MS, 100, true);
        assert_eq!(world.desk.addressed(), None);
        assert_eq!(
            world.notices().last(),
            Some(&(Some(Who(0)), Notice::NoLongerListed))
        );
        let rows = world.desk.agents();
        assert!(!rows[0].listed && rows[1].listed);
        assert_eq!(world.number(Who(0), &mine), 1);
        let from = world.calls.len();
        world.enter("/stop 1");
        world.pump();
        assert_eq!(
            world.calls[from].1,
            Sig::Typed(0),
            "its numbers are still its own"
        );
        for line in ["@hobi", "@hobi tidy"] {
            let from = world.calls.len();
            world.enter(line);
            world.pump();
            let typed = world.calls[from..]
                .iter()
                .any(|(_, s)| matches!(s, Sig::Typed(_)));
            assert!(!typed, "{line}");
            assert_eq!(
                world.notices().last(),
                Some(&(None, Notice::NotAnAgent)),
                "{line}"
            );
        }
        assert_eq!(world.desk.complete("@ho"), None);
        assert_eq!(world.desk.complete("@").as_deref(), Some("jin "));
    }

    #[test]
    fn an_agent_absent_from_an_incomplete_list_is_left_as_it_was() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        world.model.agents[0].2 = false;
        world.model.undecided = 1;
        world.run(ROSTER_EVERY_MS, 100, true);
        assert_eq!(world.desk.addressed(), Some(Who(0)));
        assert!(world.desk.agents()[0].listed);
        assert!(!world
            .notices()
            .iter()
            .any(|(_, n)| *n == Notice::NoLongerListed));
        let from = world.now;
        world.enter("tidy");
        world.pump();
        assert!(world.since(from).contains(&Sig::Typed(0)));
    }

    #[test]
    fn an_agent_that_joins_the_list_can_be_named() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        world
            .model
            .agents
            .push(("suga".into(), AgentStanding::Enrolled, true));
        world.model.give(1, TaskState::Reported);
        world.run(ROSTER_EVERY_MS, 100, true);
        assert_eq!(world.desk.names(), ["hobi", "suga"]);
        assert_eq!(world.desk.agents()[1].waiting, 1);
        assert!(world.times(&Sig::List(1)).contains(&ROSTER_EVERY_MS));
        world.enter("@suga tidy");
        world.pump();
        assert!(world.since(ROSTER_EVERY_MS).contains(&Sig::Typed(1)));
        assert_eq!(world.desk.complete("@s").as_deref(), Some("uga "));
    }

    #[test]
    fn an_agent_put_on_hold_refuses_tasks_and_the_others_keep_working() {
        let mut model = Model::new(&["hobi", "jin"]);
        model.give(0, TaskState::Working);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        world.model.agents[1].1 = AgentStanding::Contained;
        world.run(ROSTER_EVERY_MS, 100, true);
        assert_eq!(world.desk.agents()[1].standing, Some(Standing::Contained));
        let from = world.calls.len();
        world.enter("@jin tidy");
        assert_eq!(
            world.notices().last(),
            Some(&(Some(Who(1)), Notice::AgentContained))
        );
        world.enter("tidy");
        world.run(world.now + 3_000, 100, true);
        let calls = world.since(world.calls[from].0);
        assert!(!calls.contains(&Sig::Typed(1)), "{calls:?}");
        assert!(calls.contains(&Sig::Typed(0)), "{calls:?}");
        assert!(
            calls
                .iter()
                .filter(|s| matches!(s, Sig::Poll(0, _)))
                .count()
                >= 2
        );
    }

    #[test]
    fn one_agent_refusing_every_verb_starves_no_other_and_costs_at_most_13_lists_and_13_acknowledgements_a_minute(
    ) {
        let mut model = Model::new(&["hobi", "jin"]);
        model.give(0, TaskState::Working);
        model.give(1, TaskState::Working);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        let of_jin: Vec<TaskRef> = (0..32).map(|_| world.given("@jin tidy")).collect();
        for task in &of_jin {
            world.model.work(task);
            world.model.report(task);
        }
        world.run(world.now + 20_000, 100, false);
        assert_eq!(world.desk.rows[1].book.owed(), 32, "jin's reports placed");
        world.fault = Box::new(|sig| match sig {
            Sig::List(1) | Sig::Poll(1, _) | Sig::Collect(1, ..) => Fault::Refuse,
            _ => Fault::None,
        });
        let from = world.now;
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.model.report(&mine);
        world.run(from + MINUTE, 100, true);
        let of_jin = |pick: fn(&Sig) -> bool| {
            world
                .calls
                .iter()
                .filter(|(at, s)| *at >= from && pick(s))
                .count()
        };
        let lists =
            of_jin(|s| matches!(s, Sig::List(1) | Sig::Poll(1, _) | Sig::Collect(1, None, _)));
        let acks = of_jin(|s| matches!(s, Sig::Collect(1, Some(_), _)));
        assert!(
            lists <= 13 && acks <= 13,
            "{lists} lists, {acks} acknowledgements"
        );
        let polls = polls_of(&world, Who(0));
        let polls: Vec<u64> = polls.into_iter().filter(|at| *at >= from).collect();
        assert!(polls.len() >= 55, "{polls:?}");
        assert_eq!(
            world.removed.len(),
            1,
            "hobi's report read and acknowledged"
        );
    }

    #[test]
    fn inbox_asks_only_agents_with_reports_waiting_and_says_when_none_wait() {
        let mut model = Model::new(&["hobi", "jin", "jimin"]);
        model.give(0, TaskState::Reported);
        model.give(2, TaskState::Reported);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        let from = world.calls.len();
        world.enter("/inbox");
        world.pump();
        let calls: Vec<Sig> = world.calls[from..].iter().map(|(_, s)| s.clone()).collect();
        assert_eq!(calls, [Sig::Agents, inbox_of(Who(0)), inbox_of(Who(2))]);
        assert_eq!(world.reports().len(), 2);
        world.run(world.now + 1_000, 100, true);
        assert!(world.model.reports_left().is_empty());
        world.enter("/inbox");
        world.pump();
        assert_eq!(world.notices().last(), Some(&(None, Notice::NoReports)));
    }

    /// This session's own report, read and placed and not yet seen.
    fn placed_unseen(world: &mut World) -> TaskRef {
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.model.report(&mine);
        world.run(world.now + 3_000, 100, false);
        assert_eq!(world.reports().len(), 1, "read and placed");
        mine
    }

    fn no_reports_said(world: &World) -> usize {
        world
            .notices()
            .iter()
            .filter(|(_, n)| *n == Notice::NoReports)
            .count()
    }

    #[test]
    fn inbox_finds_a_report_that_came_while_one_placed_here_was_collected_elsewhere() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        let mine = placed_unseen(&mut world);
        world.model.collected_elsewhere(&mine);
        world.model.give(0, TaskState::Reported);
        world.enter("/inbox");
        world.pump();
        assert_eq!(no_reports_said(&world), 0);
        assert!(!world.desk.counts().nothing_waiting);
        world.run(world.now + 3_000, 100, true);
        assert_eq!(world.reports().len(), 2, "the other session's report read");
        assert_eq!(no_reports_said(&world), 0);
        assert!(world.model.reports_left().is_empty());
    }

    #[test]
    fn inbox_finds_a_report_that_came_while_an_acknowledgement_applied_was_refused() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        placed_unseen(&mut world);
        world.fault = Box::new(|sig| match sig {
            sig if is_ack(sig) => Fault::Applied,
            _ => Fault::None,
        });
        world.draw();
        world.pump();
        assert_eq!(world.removed.len(), 1, "applied, and answered refused");
        world.fault = Box::new(|_| Fault::None);
        world.model.give(0, TaskState::Reported);
        world.enter("/inbox");
        world.pump();
        assert_eq!(no_reports_said(&world), 0);
        assert!(!world.desk.counts().nothing_waiting);
        world.run(world.now + crate::book::COLLECT_IDLE_MS + 1_000, 100, true);
        assert_eq!(world.reports().len(), 2, "the other session's report read");
        assert_eq!(no_reports_said(&world), 0);
        assert!(world.model.reports_left().is_empty());
    }

    #[test]
    fn inbox_with_only_this_sessions_unseen_report_says_it_is_at_the_kernel_and_never_later_that_none_wait(
    ) {
        let mut world = World::of(&["hobi"]);
        world.pump();
        placed_unseen(&mut world);
        world.enter("/inbox");
        world.pump();
        assert_eq!(world.desk.answers, [Notice::InboxReading(1)]);
        assert!(!world.desk.counts().nothing_waiting);
        let from = world.calls.len();
        world.draw();
        world.run(world.now + 3_000, 100, true);
        assert!(world.calls[from..]
            .iter()
            .any(|(_, s)| *s == inbox_of(HOBI)));
        assert_eq!(world.desk.answers, [Notice::InboxReading(1)]);
        assert_eq!(no_reports_said(&world), 0);
        assert_eq!(world.reports().len(), 1, "nothing else was read");
    }

    #[test]
    fn a_report_that_reaches_jin_while_hobis_read_waits_is_never_answered_with_none_waiting() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        placed_unseen(&mut world);
        world.enter("/inbox");
        world.pump();
        world.model.give(1, TaskState::Reported);
        world.run(world.now + 2_000, 100, false);
        world.draw();
        world.run(world.now + 3_000, 100, true);
        assert_eq!(
            no_reports_said(&world),
            0,
            "said while jin's report is at the kernel"
        );
        assert_eq!(world.desk.answers, [Notice::InboxReading(1)]);
    }

    #[test]
    fn an_agent_whose_acknowledgements_are_refused_ends_its_inbox_with_one_failure_said() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        placed_unseen(&mut world);
        world.model.give(0, TaskState::Reported);
        world.fault = Box::new(|sig| match sig {
            sig if is_ack(sig) => Fault::Refuse,
            _ => Fault::None,
        });
        world.draw();
        world.pump();
        world.enter("/inbox");
        world.run(world.now + MINUTE, 100, true);
        let failed = world
            .notices()
            .into_iter()
            .filter(|n| *n == (Some(HOBI), Notice::InboxFailed(REFUSED)))
            .count();
        assert_eq!(failed, 1, "{:?}", world.notices());
        assert_eq!(world.desk.answers, [Notice::InboxReading(2)]);
    }

    #[test]
    fn a_second_inbox_after_an_agent_left_the_list_is_answered() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        for line in ["@jin tidy", "tidy"] {
            let task = world.given(line);
            world.model.work(&task);
            world.model.report(&task);
        }
        world.run(world.now + 3_000, 100, false);
        assert_eq!(world.reports().len(), 2, "both read and placed, unseen");
        world.enter("/inbox");
        world.pump();
        world.model.agents[1].2 = false;
        world.run(world.now + ROSTER_EVERY_MS, 100, false);
        assert!(!world.desk.rows[1].listed);
        world.enter("/inbox");
        world.pump();
        let mut at = world.conv.first();
        while let Some(id) = at {
            if world.conv.who(id) == Some(HOBI) {
                world.conv.seen(id, id);
            }
            at = world.conv.next(id);
        }
        world.observe();
        world.run(world.now + 3_000, 100, false);
        assert_eq!(
            world.desk.answers,
            [Notice::InboxReading(2), Notice::InboxReading(1)]
        );
    }

    #[test]
    fn an_agent_an_incomplete_list_leaves_out_has_no_reports_counted() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        let theirs = world.model.give(1, TaskState::Reported);
        world.run(ROSTER_EVERY_MS, 100, false);
        assert_eq!(world.desk.counts().inbox, 1);
        assert_eq!(world.desk.agents()[1].waiting, 1);
        world.model.agents[1].2 = false;
        world.model.undecided = 1;
        world.model.collected_elsewhere(&theirs);
        world.run(2 * ROSTER_EVERY_MS, 100, false);
        assert!(!world.desk.complete);
        assert_eq!(world.desk.counts().inbox, 0);
        assert_eq!(world.desk.agents()[1].waiting, 0);
    }

    #[test]
    fn nothing_waiting_is_claimed_only_from_a_complete_fresh_list_where_no_agent_has_any() {
        let mut world = World::of(&["hobi", "jin"]);
        world.pump();
        assert!(world.desk.counts().nothing_waiting);
        let theirs = world.model.give(1, TaskState::Reported);
        world.run(ROSTER_EVERY_MS, 100, false);
        assert!(!world.desk.counts().nothing_waiting, "jin has one");
        world.model.collected_elsewhere(&theirs);
        world.run(2 * ROSTER_EVERY_MS, 100, false);
        assert!(world.desk.counts().nothing_waiting);
        world.model.undecided = 1;
        world.run(3 * ROSTER_EVERY_MS, 100, false);
        assert!(
            !world.desk.counts().nothing_waiting,
            "the list is incomplete"
        );
        world.model.undecided = 0;
        world.fault = Box::new(|sig| match sig {
            Sig::Agents => Fault::Refuse,
            _ => Fault::None,
        });
        world.run(4 * ROSTER_EVERY_MS, 100, false);
        assert!(!world.desk.counts().nothing_waiting, "the list failed");
        world.fault = Box::new(|_| Fault::None);
        world.run(5 * ROSTER_EVERY_MS, 100, false);
        assert!(world.desk.counts().nothing_waiting);
    }

    #[test]
    fn an_agent_that_leaves_the_list_takes_its_reports_out_of_the_counts() {
        let mut world = World::of(&["hobi", "jin"]);
        world.model.give(1, TaskState::Reported);
        world.pump();
        world.run(ROSTER_EVERY_MS, 100, false);
        assert_eq!(world.desk.counts().inbox, 1);
        world.model.agents[1].2 = false;
        world.run(2 * ROSTER_EVERY_MS, 100, false);
        assert_eq!(world.desk.counts().inbox, 0);
        assert_eq!(world.desk.agents()[1].waiting, 0);
        assert!(world.desk.counts().nothing_waiting);
        world.enter("/inbox");
        world.pump();
        assert_eq!(world.notices().last(), Some(&(None, Notice::NoReports)));
    }

    #[test]
    fn a_failure_never_sent_leaves_the_desks_link_whatever_the_agents_own() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        world.fault = Box::new(|sig| match sig {
            Sig::Agents => Fault::Down,
            _ => Fault::None,
        });
        world.run(ROSTER_EVERY_MS, 100, false);
        assert_eq!(world.desk.link(), Link::Unreachable);
        assert_eq!(world.desk.rows[0].book.link(), Link::Connected);
        world.enter("tidy");
        let Some(Call::Agent(HOBI, Op::Submit { .. })) = world.desk.next_op(world.now, &world.conv)
        else {
            panic!("the request goes first");
        };
        let why = Failure::NotSent(crate::Untrusted::from("no route"));
        world.desk.done(Err(why), world.now, &mut world.conv);
        assert_eq!(world.desk.link(), Link::Unreachable);
    }

    #[test]
    fn a_session_report_that_lands_while_the_inbox_is_read_is_acknowledged_on_its_own() {
        let mut model = Model::new(&["hobi"]);
        model.give(0, TaskState::Reported);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        let mine = world.given("tidy");
        world.model.work(&mine);
        world.model.report(&mine);
        world.enter("/inbox");
        world.pump();
        assert_eq!(
            world.reports(),
            [
                (
                    Some(Who(0)),
                    Body::Report {
                        task: 2,
                        away: true
                    }
                ),
                (
                    Some(Who(0)),
                    Body::Report {
                        task: 1,
                        away: false
                    }
                ),
            ]
        );
        world.enter("/tasks");
        world.run(world.now + 3_000, 100, false);
        assert!(
            !world.since(0).contains(&read_of(Who(0), &mine)),
            "placed and unseen, not read again"
        );
        world.run(world.now + 3_000, 100, true);
        let mine_seq = world.model.rseq;
        assert!(world
            .since(0)
            .contains(&Sig::Collect(0, Some(mine_seq), Some(mine.clone()))));
        assert!(
            !world.since(0).contains(&read_of(Who(0), &mine)),
            "placed once, not read again"
        );
        assert!(world.model.reports_left().is_empty());
    }

    #[test]
    fn tasks_rereads_every_agent_and_lists_held_first() {
        let mut model = Model::new(&["hobi", "jin"]);
        let one = model.give(0, TaskState::Working);
        let two = model.give(0, TaskState::Held);
        let three = model.give(1, TaskState::Working);
        let four = model.give(1, TaskState::Held);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        let from = world.calls.len();
        assert_eq!(world.enter("/tasks"), Went::Tasks);
        world.pump();
        let mut lists: Vec<Sig> = world.calls[from..]
            .iter()
            .map(|(_, s)| s.clone())
            .filter(|s| matches!(s, Sig::List(_)))
            .collect();
        lists.sort();
        assert_eq!(lists, [Sig::List(0), Sig::List(1)]);
        let order: Vec<(Who, u32)> = world
            .desk
            .tasks()
            .iter()
            .map(|r| (r.who, r.line.number))
            .collect();
        let n = |who, t: &TaskRef| (who, world.number(who, t));
        assert_eq!(
            order,
            [
                n(Who(1), &four),
                n(Who(0), &two),
                n(Who(1), &three),
                n(Who(0), &one)
            ]
        );
        assert!(world.desk.animating());
    }

    #[test]
    fn signing_out_is_said_once_halts_every_book_and_refuses_what_is_typed() {
        let mut model = Model::new(&["hobi", "jin"]);
        model.give(0, TaskState::Working);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        world.pump();
        world.enter("tidy");
        world.enter("/stop all");
        world.enter("@jin x");
        let Some(first) = world.desk.next_op(world.now, &world.conv) else {
            panic!("the submit");
        };
        assert!(matches!(first, Call::Agent(Who(0), Op::Submit { .. })));
        world.desk.signed_out(&mut world.conv);
        world.desk.signed_out(&mut world.conv);
        assert_eq!(
            world
                .notices()
                .iter()
                .filter(|(_, n)| *n == Notice::SignedOut)
                .count(),
            1
        );
        assert!(world.desk.stopped());
        assert_eq!(
            world.desk.unsent(),
            3,
            "the submit in flight, the stop of all work, jin's"
        );
        assert!(!world.desk.in_flight());
        let from = world.calls.len();
        world.run(MINUTE, 500, true);
        assert_eq!(world.calls.len(), from, "nothing more is sent");
        let not_taken = world.desk.not_taken();
        for (line, steering) in [
            ("more", true),
            ("@jin more", true),
            ("/stop 1", true),
            ("/stop all", true),
            ("/status", false),
            ("/inbox", false),
            ("@jin", false),
        ] {
            let before = world.desk.not_taken();
            assert_eq!(world.enter(line), Went::Stay);
            assert_eq!(
                world.notices().last(),
                Some(&(None, Notice::SignedOutNotSent)),
                "{line}"
            );
            assert_eq!(
                world.desk.not_taken(),
                before + usize::from(steering),
                "{line}"
            );
        }
        assert_eq!(world.desk.not_taken(), not_taken + 4);
        world.enter("/help");
        assert_eq!(world.notices().last(), Some(&(None, Notice::Help)));
        assert_eq!(world.enter("/bye"), Went::Leave);
        assert!(world.desk.tasks().is_empty() && !world.desk.animating());
        assert_eq!(world.desk.counts().open, None);
        assert!(world.calls.len() == from);
    }

    #[test]
    fn the_link_is_set_from_every_answer() {
        let mut world = World::of(&["hobi"]);
        assert_eq!(world.desk.link(), Link::Connected);
        world.pump();
        assert_eq!(world.desk.link(), Link::Connected);
        for (fault, link) in [
            (
                Failure::Unreachable { maybe_sent: false },
                Link::Unreachable,
            ),
            (Failure::Clock, Link::Clock),
            (Failure::Unreadable, Link::Unreadable),
            (
                Failure::NotSent(crate::Untrusted::from("x")),
                Link::Unreadable,
            ),
            (REFUSED, Link::Connected),
        ] {
            world.now += ROSTER_EVERY_MS;
            let Some(Call::Agents) = world.desk.next_op(world.now, &world.conv) else {
                panic!("{fault:?}: the list is due");
            };
            world
                .desk
                .done(Err(fault.clone()), world.now, &mut world.conv);
            assert_eq!(world.desk.link(), link, "{fault:?}");
        }
        world.enter("tidy");
        assert!(world.desk.next_op(world.now, &world.conv).is_some());
        world
            .desk
            .done(Ok(Answer::Tasks(vec![])), world.now, &mut world.conv);
        assert_eq!(
            world.desk.link(),
            Link::Unreadable,
            "an answer to something else"
        );
        world.now += ROSTER_RETRY_MS;
        assert!(matches!(
            world.desk.next_op(world.now, &world.conv),
            Some(Call::Agents)
        ));
        world
            .desk
            .done(Ok(Answer::Tasks(vec![])), world.now, &mut world.conv);
        assert_eq!(world.desk.link(), Link::Unreadable);
        assert!(world.desk.counts().stale);
        world.now += ROSTER_RETRY_MS;
        assert!(matches!(
            world.desk.next_op(world.now, &world.conv),
            Some(Call::Agents)
        ));
        let (entries, undecided) = world.model.roster();
        world.desk.done(
            Ok(Answer::Agents { entries, undecided }),
            world.now,
            &mut world.conv,
        );
        assert_eq!(world.desk.link(), Link::Connected);
    }

    #[test]
    fn agents_asks_for_the_agent_list_at_once() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        world.now = 1_000;
        assert_eq!(world.enter("/agents"), Went::Agents);
        world.pump();
        assert_eq!(world.times(&Sig::Agents), [1_000]);
        world.run(5_900, 100, true);
        assert_eq!(
            world.times(&Sig::Agents),
            [1_000],
            "five seconds after its answer"
        );
        world.wait(100);
        assert_eq!(world.times(&Sig::Agents), [1_000, 6_000]);
    }

    #[test]
    fn agents_and_counts_say_what_each_agent_holds() {
        let mut model = Model::new(&["hobi", "jin", "jimin"]);
        model.agents[1].1 = AgentStanding::Undecided;
        model.give(0, TaskState::Working);
        model.give(0, TaskState::Held);
        model.give(2, TaskState::Reported);
        model.give(2, TaskState::Reported);
        let mut world = World::open(model, Some("hobi"), Conversation::new(1 << 20, 4096));
        let rows = world.desk.agents();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[0],
            AgentRow {
                who: Who(0),
                standing: Some(Standing::Enrolled),
                listed: true,
                board: false,
                open: None,
                waiting: 0,
            }
        );
        assert_eq!(rows[1].standing, None);
        assert_eq!(rows[2].waiting, 2);
        world.pump();
        let rows = world.desk.agents();
        assert_eq!(rows[0].open, Some(2));
        assert_eq!(rows[2].open, Some(0));
        let counts = world.desk.counts();
        assert_eq!(
            counts,
            Counts {
                agents: None,
                open: Some(2),
                held: 1,
                inbox: 2,
                room: 0,
                notices: false,
                stale: false,
                nothing_waiting: false,
            }
        );
        let mut entries = world.model.roster().0;
        entries[0].board = true;
        assert!(Desk::new(&entries, 0, None).agents()[0].board);
    }

    #[test]
    fn tick_says_the_desks_notices_before_any_agents_and_places_what_waits() {
        let mut model = Model::new(&["hobi", "jin"]);
        model.agents[1].1 = AgentStanding::Contained;
        model.pad = 740;
        model.give(0, TaskState::Reported);
        let mut world = World::open(model, Some("hobi"), Conversation::new(3 * 256, 256));
        world.pump();
        world.enter("/inbox");
        world.pump();
        assert_eq!(world.reports().len(), 1);
        world.enter("@jin tidy");
        world.enter("@jin");
        assert!(world.notices().is_empty(), "no room");
        assert!(world.desk.counts().notices);
        assert!(!world.tick());
        world.draw();
        assert!(world.tick());
        assert_eq!(
            world.notices(),
            [
                (Some(Who(1)), Notice::Addressing),
                (Some(Who(1)), Notice::AgentContained)
            ]
        );
        assert!(!world.desk.counts().notices);
    }

    #[test]
    fn the_notices_count_is_set_by_the_desks_notices_or_any_agents_alone() {
        for (line, desk, book) in [("@jin", 1, 0), ("@jin tidy", 0, 1)] {
            let mut model = Model::new(&["hobi", "jin"]);
            model.agents[1].1 = AgentStanding::Contained;
            model.pad = 740;
            model.give(0, TaskState::Reported);
            let mut world = World::open(model, Some("hobi"), Conversation::new(3 * 256, 256));
            world.pump();
            world.enter("/inbox");
            world.pump();
            world.enter(line);
            let books: usize = world
                .desk
                .rows
                .iter()
                .map(|row| row.book.notices_waiting())
                .sum();
            assert_eq!((world.desk.unsaid.waiting(), books), (desk, book), "{line}");
            assert!(world.desk.counts().notices, "{line}");
            world.draw();
            world.tick();
            assert!(!world.desk.counts().notices, "{line}");
        }
    }

    #[test]
    fn leaving_counts_the_stop_of_all_work_in_flight() {
        let mut world = World::of(&["hobi"]);
        world.enter("/stop all");
        let call = world.desk.next_op(world.now, &world.conv);
        assert!(matches!(call, Some(Call::StopAll)), "{call:?}");
        assert_eq!(world.enter("/bye"), Went::Stay);
        assert_eq!(world.notices().last(), Some(&(None, Notice::Unanswered(1))));
    }

    #[test]
    fn signing_out_counts_each_stop_of_all_work_queued_or_in_flight_as_unsent() {
        let mut world = World::of(&["hobi"]);
        world.pump();
        world.enter("/stop all");
        let call = world.desk.next_op(world.now, &world.conv);
        assert!(matches!(call, Some(Call::StopAll)), "{call:?}");
        world.enter("/stop all");
        assert!(!world.desk.stopped());
        world.desk.signed_out(&mut world.conv);
        assert!(world.desk.stopped());
        assert_eq!(
            world.desk.unsent(),
            2,
            "the one in flight and the one queued"
        );
    }

    #[test]
    fn after_a_poll_the_ring_and_the_polls_go_on_from_the_next_agent() {
        let mut world = world_of(&names(3), true);
        world.desk.addressed = Some(Who(0));
        world.pump();
        let mine = world.given("tidy");
        let jins = world.given("@a1 tidy");
        for task in [&mine, &jins] {
            world.model.work(task);
            world.model.report(task);
        }
        world.run(5_000, 50, false);
        assert_eq!(world.reports().len(), 2, "both read and placed");
        let polled = |world: &World| matches!(world.calls.last(), Some((at, Sig::Poll(0, _))) if *at == world.now);
        for _ in 0..100 {
            if polled(&world) {
                break;
            }
            world.wait(50);
        }
        assert!(
            polled(&world),
            "{:?}",
            &world.calls[world.calls.len() - 6..]
        );
        world.draw();
        let from = world.calls.len();
        world.pump();
        let acks: Vec<u16> = world.calls[from..]
            .iter()
            .filter_map(|(_, sig)| match sig {
                Sig::Collect(who, Some(_), _) => Some(*who),
                _ => None,
            })
            .collect();
        assert_eq!(acks, [1, 0], "a1 first, after a0's poll");

        let mut model = Model::new(&["a0", "a1", "a2"]);
        model.page = 1;
        for agent in [0, 0, 0, 1, 2] {
            model.give(agent, TaskState::Working);
        }
        let mut world = World::open(model, None, Conversation::new(1 << 20, 4096));
        world.run(2_000, 50, true);
        let polls: Vec<u16> = world
            .calls
            .iter()
            .filter_map(|(_, sig)| match sig {
                Sig::Poll(who, _) => Some(*who),
                _ => None,
            })
            .take(5)
            .collect();
        assert_eq!(polls, [0, 1, 2, 0, 0], "a0's next pages wait their turn");
    }

    #[test]
    fn a_new_name_past_the_row_cap_gets_no_row_and_leaves_the_list_incomplete() {
        let names = names(AGENTS_MAX);
        let mut world = world_of(&names, false);
        world.pump();
        assert_eq!(world.desk.counts().agents, Some(count(AGENTS_MAX)));
        world.model.agents[0].2 = false;
        world
            .model
            .agents
            .push(("newcomer".into(), AgentStanding::Enrolled, true));
        world.run(ROSTER_EVERY_MS, 100, false);
        assert_eq!(world.desk.names().len(), AGENTS_MAX);
        assert_eq!(world.desk.counts().agents, None);
        assert!(
            world.desk.agents()[0].listed,
            "an incomplete list unlists nobody"
        );
        assert_eq!(world.desk.aim("@newcomer tidy"), Aim::Unknown);
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    #[test]
    fn a_seeded_run_over_several_agents_removes_nothing_unseen_and_shows_nothing_twice() {
        let lines = [
            "tidy",
            "@jin tidy",
            "@jimin tidy",
            "@jin",
            "@hobi",
            "/stop",
            "/drop",
            "/add more",
            "/status",
            "/list",
            "/tasks",
            "/inbox",
            "/agents",
            "/stop all",
            "/stop 1",
            "/drop 2",
            "/add 3 more",
            "/status 2",
        ];
        for seed in 1..=24u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut model = Model::new(&["hobi", "jin", "jimin"]);
            model.pad = 200;
            model.page = 2;
            for agent in [0, 1, 1, 2] {
                model.give(agent, TaskState::Reported);
            }
            model.give(1, TaskState::Working);
            let mut world = World::open(model, Some("hobi"), Conversation::new(8 * 256, 256));
            let mut faults = Rng(seed);
            world.fault = Box::new(move |_| match faults.below(100) {
                0..=7 => Fault::Lose,
                8..=12 => Fault::Refuse,
                13..=15 => Fault::Down,
                16..=19 => Fault::Applied,
                _ => Fault::None,
            });
            for _ in 0..2_000 {
                match rng.below(100) {
                    0..=7 => {
                        let line = lines[usize::try_from(rng.below(lines.len() as u64)).unwrap()];
                        world.enter(line);
                    }
                    8..=29 => {
                        let n = world.model.tasks.len() as u64;
                        if n > 0 {
                            let at = usize::try_from(rng.below(n)).unwrap();
                            let task = world.model.tasks[at].task.clone();
                            match (world.model.tasks[at].state, rng.below(4)) {
                                (TaskState::Queued, _) => world.model.work(&task),
                                (TaskState::Working, 0) => world.model.hold(&task),
                                (TaskState::Working, _) => {
                                    world.model.report(&task);
                                }
                                (TaskState::Reported, 0) => world.model.hold(&task),
                                (TaskState::Held, _) => world.model.release(&task),
                                _ => {}
                            }
                        }
                    }
                    30..=32 => {
                        let agent = usize::try_from(rng.below(3)).unwrap();
                        world.model.give(agent, TaskState::Queued);
                    }
                    33 => world.model.agents[2].2 ^= true,
                    61..=66 => {
                        let held_here = rng.below(2) == 0;
                        let reported: Vec<TaskRef> = world
                            .model
                            .tasks
                            .iter()
                            .filter(|t| Model::collectable(t))
                            .filter(|t| {
                                let key = (t.task.clone(), t.rseq.unwrap());
                                !held_here || world.received.contains(&key)
                            })
                            .map(|t| t.task.clone())
                            .collect();
                        if !reported.is_empty() {
                            let at = rng.below(reported.len() as u64);
                            let task = &reported[usize::try_from(at).unwrap()];
                            world.model.collected_elsewhere(task);
                        }
                    }
                    67..=70 => {
                        world.enter("/inbox");
                    }
                    34 => world.model.undecided ^= 1,
                    35 => {
                        world.model.agents[1].1 = match world.model.agents[1].1 {
                            AgentStanding::Enrolled => AgentStanding::Contained,
                            _ => AgentStanding::Enrolled,
                        };
                    }
                    36..=55 => world.draw(),
                    56..=60 => {
                        if let Some(first) = world.conv.first() {
                            world.conv.seen(first, first);
                            world.observe();
                        }
                    }
                    _ => {}
                }
                world.wait(rng.below(400));
            }
            world.fault = Box::new(|_| Fault::None);
            world.model.undecided = 0;
            world.model.agents[1].1 = AgentStanding::Enrolled;
            world.model.agents[2].2 = true;
            let held: Vec<TaskRef> = world
                .model
                .tasks
                .iter()
                .filter(|t| t.state == TaskState::Held)
                .map(|t| t.task.clone())
                .collect();
            for task in &held {
                world.model.release(task);
            }
            let end = world.now + MINUTE;
            world.run(end, 200, true);
            world.enter("/inbox");
            world.run(end + MINUTE, 200, true);
            assert!(
                world.model.reports_left().is_empty(),
                "seed {seed}: {:?} left",
                world.model.reports_left()
            );
            assert_eq!(
                world.inboxes.0, world.inboxes.1,
                "seed {seed}: an /inbox unanswered"
            );
        }
    }
}
