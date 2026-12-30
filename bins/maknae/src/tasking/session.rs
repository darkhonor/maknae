use super::text::{self, Words};
use crate::screen::{Counts, HeaderLine, HeaderState, Summary};
use maknae_client::{Answer, Book, Conversation, Entered, Failure, Link, Op, Standing};
use maknae_proto::BoardUnseen;
use zeroize::Zeroizing;

pub(crate) const SPIN_MS: u64 = 100;

/// The only way the terminal reaches the task book, and the words the
/// terminal shows for what the book holds.
pub(crate) struct Session {
    book: Book,
    words: Words,
    status: Vec<String>,
    now: u64,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.book, f)
    }
}

impl Session {
    pub(crate) fn new(agent: &str, standing: Standing, announce: bool) -> Session {
        Session {
            book: Book::new(standing, announce),
            words: Words::new(agent),
            status: Vec::new(),
            now: 0,
        }
    }

    pub(crate) fn agent(&self) -> &str {
        self.words.agent()
    }

    pub(crate) fn words(&self) -> &Words {
        &self.words
    }

    /// One row per shown task, its indicator as at the last clock reading.
    pub(crate) fn status(&self) -> &[String] {
        &self.status
    }

    pub(crate) fn header(&self) -> HeaderLine {
        let summary = self.summary();
        let right = match summary.reports_waiting {
            0 if summary.notice_waiting => "a notice is waiting: scroll down to read on".into(),
            0 => String::new(),
            1 => "1 report waiting: scroll down to read on".into(),
            n => format!("{n} reports waiting: scroll down to read on"),
        };
        HeaderLine {
            left: format!(
                "{} · {}",
                self.words.agent(),
                text::header_state(summary.state)
            ),
            right,
        }
    }

    pub(crate) fn summary(&self) -> Summary {
        let state = match (self.book.stopped(), self.book.link(), self.book.standing()) {
            (true, _, _) => HeaderState::LoginEnded,
            (_, Link::Unreachable, _) => HeaderState::Unreachable,
            (_, Link::Unreadable, _) => HeaderState::Unreadable,
            (_, Link::Unauthenticated, _) => HeaderState::NoIdentity,
            (_, Link::Clock, _) => HeaderState::Clock,
            (_, _, Standing::Removed) => HeaderState::Removed,
            (_, _, Standing::Contained) => HeaderState::Contained,
            (_, _, Standing::Withdrawn) => HeaderState::Withdrawn,
            (_, Link::Connecting, Standing::Enrolled) => HeaderState::Connecting,
            (_, Link::Connected, Standing::Enrolled) => HeaderState::Connected,
        };
        let tasks = self.book.tasks();
        let counts = self.book.list_read().then(|| Counts {
            tasks: tasks.len(),
            held: self.book.held().len(),
        });
        Summary {
            state,
            counts,
            reports_waiting: self.book.reports_waiting(),
            notice_waiting: self.book.notices_waiting() > 0,
            newest: tasks.into_iter().max_by_key(|task| task.number),
            at_ms: self.now,
        }
    }

    /// The connection as the header names it.
    pub(crate) fn link(&self) -> &'static str {
        match self.book.link() {
            Link::Connecting => text::CONNECTING,
            Link::Connected => text::CONNECTED,
            Link::Unreachable => text::UNREACHABLE,
            Link::Unreadable => text::UNREADABLE,
            Link::Unauthenticated => text::NO_IDENTITY,
            Link::Clock => text::CLOCK,
        }
    }

    pub(crate) fn enter(
        &mut self,
        line: Zeroizing<String>,
        now: u64,
        conv: &mut Conversation,
    ) -> Entered {
        let entered = self.book.enter(line, now, conv);
        self.render(now);
        entered
    }

    pub(crate) fn leave(&mut self, conv: &mut Conversation) -> Entered {
        self.book.leave(conv)
    }

    pub(crate) fn next_op(&mut self, now: u64, conv: &Conversation) -> Option<Op> {
        self.book.next_op(now, conv)
    }

    pub(crate) fn done(
        &mut self,
        answer: Result<Answer, Failure>,
        now: u64,
        conv: &mut Conversation,
    ) {
        self.book.done(answer, now, conv);
        self.render(now);
    }

    pub(crate) fn unseen(&mut self, unseen: BoardUnseen, conv: &mut Conversation) {
        self.book.unseen(unseen, conv);
    }

    /// True when the screen changed: what the book's tick says, or a running
    /// task's indicator turned.
    pub(crate) fn tick(&mut self, now: u64, conv: &mut Conversation) -> bool {
        let changed = self.book.tick(now, conv);
        let turned = now / SPIN_MS != self.now / SPIN_MS;
        self.render(now);
        changed || turned && self.book.tasks().iter().any(|t| t.running)
    }

    /// The login ended. No tick follows, so the status rows are cleared here.
    pub(crate) fn stop(&mut self, conv: &mut Conversation) {
        self.book.signed_out(conv);
        self.render(self.now);
    }

    fn render(&mut self, now: u64) {
        self.now = now;
        self.status = self
            .book
            .tasks()
            .iter()
            .map(|task| self.words.status(task, now))
            .collect();
    }

    pub(crate) fn animating(&self) -> bool {
        self.book.animating()
    }

    pub(crate) fn stopped(&self) -> bool {
        self.book.stopped()
    }

    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> bool {
        self.book.in_flight()
    }

    #[cfg(test)]
    pub(crate) fn unanswered(&self) -> usize {
        self.book.unanswered()
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.book.queued()
    }

    pub(crate) fn busy(&self) -> bool {
        self.book.busy()
    }

    pub(crate) fn unsent(&self) -> usize {
        self.book.unsent()
    }

    pub(crate) fn not_taken(&self) -> usize {
        self.book.not_taken()
    }

    pub(crate) fn held(&self) -> Vec<u32> {
        self.book.held()
    }

    pub(crate) fn steering_in_flight(&self) -> bool {
        self.book.steering_in_flight()
    }

    pub(crate) fn settled(&self, wait: bool) -> bool {
        self.book.settled(wait)
    }

    pub(crate) fn hurry(&mut self) {
        self.book.hurry();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::{TaskCursor, TaskId, TaskRef, TaskReportPage, TaskState, TaskView};

    fn session_with(state: TaskState) -> (Session, Conversation) {
        let mut conv = Conversation::new(1 << 20, 4096);
        let mut session = Session::new("hobi", Standing::Enrolled, false);
        let _ = session.next_op(0, &conv);
        let none = TaskReportPage {
            entries: vec![],
            next: None,
        };
        session.done(Ok(Answer::Reports(none)), 0, &mut conv);
        let _ = session.next_op(0, &conv);
        let view = TaskView {
            task: TaskRef::from_id(&TaskId([1; 16])),
            agent: "hobi".into(),
            state,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(1),
            bindings: vec![],
            reach: vec![],
        };
        session.done(Ok(Answer::Tasks(vec![view])), 0, &mut conv);
        (session, conv)
    }

    #[test]
    fn a_tick_with_only_a_held_task_is_false_though_the_spinner_would_turn() {
        let (mut session, mut conv) = session_with(TaskState::Held);
        assert_eq!(session.status(), ["· #1 held 0:00"]);
        assert!(!session.tick(SPIN_MS, &mut conv));
        let (mut session, mut conv) = session_with(TaskState::Working);
        assert!(session.tick(SPIN_MS, &mut conv));
    }

    #[test]
    fn a_tick_is_true_only_when_the_spinner_reaches_its_next_step() {
        let (mut session, mut conv) = session_with(TaskState::Working);
        assert!(session.tick(3 * SPIN_MS, &mut conv));
        assert!(!session.tick(3 * SPIN_MS + SPIN_MS / 2, &mut conv));
        assert!(session.tick(4 * SPIN_MS, &mut conv));
    }
}
