use super::text::{self, Words};
use maknae_client::{Answer, Book, Conversation, Entered, Failure, Link, Op, Standing};
use maknae_proto::BoardUnseen;
use zeroize::Zeroizing;

pub(crate) const SPIN_MS: u64 = 100;

/// The only way the terminal reaches the task book, and the words the
/// terminal shows for what the book holds.
pub(crate) struct Session {
    book: Book,
    words: Words,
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
            now: 0,
        }
    }

    pub(crate) fn agent(&self) -> &str {
        self.words.agent()
    }

    pub(crate) fn words(&self) -> &Words {
        &self.words
    }

    /// The tasks shown, newest last.
    #[cfg(test)]
    pub(crate) fn tasks(&self) -> Vec<maknae_client::TaskLine> {
        self.book.tasks()
    }

    #[cfg(test)]
    pub(crate) fn book(&self) -> &Book {
        &self.book
    }

    /// The clock reading of the last call.
    #[cfg(test)]
    pub(crate) fn now(&self) -> u64 {
        self.now
    }

    /// The connection as the header names it.
    pub(crate) fn link(&self) -> &'static str {
        match self.book.link() {
            Link::Connecting => text::CONNECTING,
            Link::Connected => text::CONNECTED,
            Link::Unreachable => text::UNREACHABLE,
            Link::Unreadable => text::UNREADABLE,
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
        self.now = now;
        entered
    }

    #[cfg(test)]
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
        self.now = now;
    }

    pub(crate) fn unseen(&mut self, unseen: BoardUnseen, conv: &mut Conversation) {
        self.book.unseen(unseen, conv);
    }

    /// True when the screen changed.
    pub(crate) fn tick(&mut self, now: u64, conv: &mut Conversation) -> bool {
        self.now = now;
        self.book.tick(now, conv)
    }

    pub(crate) fn stop(&mut self, conv: &mut Conversation) {
        self.book.signed_out(conv);
    }

    #[cfg(test)]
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
