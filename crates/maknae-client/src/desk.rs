use crate::book::unsaid::Unsaid;
use crate::book::{add_copy, steer_failure, Action, Answer, Book, Failure, Numbers, Op, Standing};
use crate::command::{parse_desk, Parsed, Typed};
use crate::notice::{Command, Notice, Sent};
use crate::store::{Conversation, Who};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;
use maknae_proto::{AgentEntry, BoardUnseen};
use zeroize::Zeroizing;

/// The most agents a session lists; past it the list counts as incomplete.
pub const AGENTS_MAX: usize = 1024;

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
}

/// Where Enter would send the line as it stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Aim {
    Nobody,
    To(Who),
    /// It begins with `@` and names no listed agent.
    Unknown,
    Command,
}

/// One typed request waiting to be sent, in the order typed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    Agent(Who),
    StopAll,
    Inbox,
}

struct Row {
    book: Book,
    listed: bool,
    undecided: bool,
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
    flight: Option<Turn>,
    unsaid: Unsaid,
    warned: bool,
    not_taken: usize,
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
        let numbers = Numbers::default();
        let kept = &entries[..entries.len().min(AGENTS_MAX)];
        let mut names = Vec::with_capacity(kept.len());
        let mut rows = Vec::with_capacity(kept.len());
        for (entry, who) in kept.iter().zip(0u16..) {
            let standing = Standing::of(entry.standing);
            names.push(entry.agent.clone());
            rows.push(Row {
                book: Book::named(
                    standing.unwrap_or(Standing::Enrolled),
                    Who(who),
                    numbers.clone(),
                ),
                listed: true,
                undecided: standing.is_none(),
            });
        }
        let complete =
            undecided == 0 && kept.len() == entries.len() && rows.iter().all(|r| !r.undecided);
        let mut desk = Desk {
            names,
            rows,
            complete,
            addressed: None,
            turns: VecDeque::new(),
            flight: None,
            unsaid: Unsaid::new(),
            warned: false,
            not_taken: 0,
        };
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
        match parse_desk(line) {
            Typed::Line(Parsed::Request | Parsed::Empty) => {
                self.addressed.map_or(Aim::Nobody, Aim::To)
            }
            Typed::At { name, .. } => self.find(&line[name]).map_or(Aim::Unknown, Aim::To),
            Typed::Usage(Command::At) => Aim::Unknown,
            Typed::Line(_) | Typed::Tasks | Typed::Inbox | Typed::Agents | Typed::Usage(_) => {
                Aim::Command
            }
        }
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
        match typed {
            Typed::Line(Parsed::Request) => match self.addressed {
                Some(who) => self.submit(who, line, now, conv),
                None => self.refuse(conv, Notice::NobodyAddressed(None)),
            },
            Typed::At { name, text } => match (self.find(&line[name]), text) {
                (Some(who), None) => {
                    self.addressed = Some(who);
                    self.say(conv, Some(who), Notice::Addressing);
                }
                (Some(who), Some(text)) => {
                    if self.taskable(who, conv) {
                        let (copy, _) = add_copy(&line[text]);
                        self.act(who, Action::Submit { text: copy }, now, conv);
                    }
                }
                (None, text) => {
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
                if let Some(who) = self.owner(number, Command::Add, conv) {
                    let text = narrowed(line, text);
                    self.act(who, Action::Add { task: number, text }, now, conv);
                }
            }
            Typed::Line(Parsed::Stop(task)) => {
                if let Some(who) = self.owner(task, Command::Stop, conv) {
                    self.act(who, Action::Stop { task }, now, conv);
                }
            }
            Typed::Line(Parsed::Drop(task)) => {
                if let Some(who) = self.owner(task, Command::Drop, conv) {
                    self.act(who, Action::Drop { task }, now, conv);
                }
            }
            Typed::Line(Parsed::Status(None)) => self.status(now, conv),
            Typed::Line(Parsed::Status(Some(n))) => {
                if let Some(who) = self.owner(Some(n), Command::Status, conv) {
                    self.act(who, Action::Status { task: Some(n) }, now, conv);
                }
            }
            Typed::Line(Parsed::List) => {
                if let Some(who) = self.owner(None, Command::List, conv) {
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
            Typed::Agents => return Went::Agents,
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
        let own = self
            .turns
            .iter()
            .chain(&self.flight)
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

    /// The next typed request to send, in the order typed, or `None` while
    /// one is in flight.
    pub fn next_op(&mut self, _now: u64, _conv: &Conversation) -> Option<Call> {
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
            self.flight = Some(turn);
            return Some(call);
        }
        None
    }

    /// The answer to the call [`Desk::next_op`] last gave.
    pub fn done(&mut self, answer: Result<Answer, Failure>, now: u64, conv: &mut Conversation) {
        match self.flight.take() {
            Some(Turn::Agent(who)) => self.row(who).book.done(answer, now, conv),
            Some(Turn::StopAll) => self.stopped_all(answer, conv),
            Some(Turn::Inbox) | None => {}
        }
    }

    /// The person's board has `unseen` posts not yet seen; none is not said.
    pub fn unseen(&mut self, unseen: BoardUnseen, conv: &mut Conversation) {
        if unseen != BoardUnseen::Exact(0) {
            self.say(conv, None, Notice::BoardUnseen(unseen));
        }
    }

    pub fn in_flight(&self) -> bool {
        self.flight.is_some()
    }

    /// Whether a submit, add, stop, drop or stop of all work is sent and unanswered.
    pub fn steering_in_flight(&self) -> bool {
        match self.flight {
            Some(Turn::Agent(who)) => self.rows[usize::from(who.0)].book.steering_in_flight(),
            Some(Turn::StopAll) => true,
            Some(Turn::Inbox) | None => false,
        }
    }

    /// Steering requests that were never sent, with any agent.
    pub fn unsent(&self) -> usize {
        let stops = self.turns.iter().filter(|t| **t == Turn::StopAll).count();
        stops + self.rows.iter().map(|row| row.book.unsent()).sum::<usize>()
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

    /// The agent a command acts on: the owner of task `number`, or with none
    /// the addressed agent.
    fn owner(
        &mut self,
        number: Option<u32>,
        command: Command,
        conv: &mut Conversation,
    ) -> Option<Who> {
        let (found, refusal) = match number {
            Some(n) => (
                self.rows
                    .iter()
                    .zip(0u16..)
                    .find(|(row, _)| row.book.has(n))
                    .map(|(_, who)| Who(who)),
                Notice::NoSuchTask(n),
            ),
            None => (self.addressed, Notice::NobodyAddressed(Some(command))),
        };
        if found.is_none() {
            if matches!(command, Command::Add | Command::Stop | Command::Drop) {
                self.not_taken += 1;
            }
            self.say(conv, None, refusal);
        }
        found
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
    use crate::store::Body;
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
    }

    impl Run {
        fn new(entries: &[AgentEntry], undecided: u32, address: Option<&str>) -> Run {
            Run {
                desk: Desk::new(entries, undecided, address),
                conv: Conversation::new(1 << 20, 4096),
                now: 0,
            }
        }

        fn open(names: &[&str], address: Option<&str>) -> Run {
            Run::new(&enrolled(names), 0, address)
        }

        fn enter(&mut self, line: &str) -> Went {
            self.desk
                .enter(Zeroizing::new(line.into()), self.now, &mut self.conv)
        }

        fn next(&mut self) -> Option<Got> {
            self.desk.next_op(self.now, &self.conv).map(got)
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

        /// The tasks of `who`'s book, read as its opening list.
        fn listed(&mut self, who: Who, views: Vec<TaskView>) {
            let book = &mut self.desk.rows[usize::from(who.0)].book;
            assert!(matches!(
                book.next_due(self.now, &self.conv, false, false),
                Some(Op::ListAll)
            ));
            book.done(Ok(Answer::Tasks(views)), self.now, &mut self.conv);
        }

        /// Whether `who`'s book has a list of its tasks due.
        fn relisting(&mut self, who: Who) -> bool {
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
            "/stop all",
            "/tasks",
            "/inbox",
            "/add tidy",
            "/help",
            "/frob",
        ];
        let standings = [
            AgentStanding::Enrolled,
            AgentStanding::Contained,
            AgentStanding::Withdrawn,
            AgentStanding::Undecided,
        ];
        let mut sends = 0;
        for line in lines {
            for address in [None, Some("hobi"), Some("jin")] {
                for standing in standings {
                    let entries = [
                        entry("hobi", AgentStanding::Enrolled),
                        entry("jin", standing),
                    ];
                    let mut run = Run::new(&entries, 0, address);
                    let aim = run.desk.aim(line);
                    run.enter(line);
                    let case = (line, address, standing, aim);
                    match run.next() {
                        Some(Got::Submit(who, _)) => {
                            sends += 1;
                            assert_eq!(aim, Aim::To(who), "{case:?}");
                        }
                        _ => assert!(run.requests().is_empty(), "{case:?}"),
                    }
                    match aim {
                        Aim::To(who) if line.starts_with('@') => {
                            assert_eq!(
                                run.desk.names()[usize::from(who.0)],
                                line[1..].split_whitespace().next().unwrap()
                            );
                        }
                        Aim::To(who) => assert_eq!(run.desk.addressed(), Some(who), "{case:?}"),
                        Aim::Nobody => assert_eq!(run.desk.addressed(), None, "{case:?}"),
                        Aim::Unknown => assert!(line.starts_with('@'), "{case:?}"),
                        Aim::Command => assert!(line.starts_with('/'), "{case:?}"),
                    }
                }
            }
        }
        assert_eq!(sends, 28, "the table sends");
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
}
