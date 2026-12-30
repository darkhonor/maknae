use super::book::{Answer, Book, Entered, Failure, Op, Standing};
use super::text::Words;
use crate::screen::store::Conversation;
use crate::screen::HeaderLine;
use maknae_proto::BoardUnseen;
use zeroize::Zeroizing;

/// The only way the terminal reaches the task book.
pub(crate) struct Session {
    book: Book,
    words: Words,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.book, f)
    }
}

impl Session {
    pub(crate) fn new(agent: &str, standing: Standing, announce: bool) -> Session {
        Session {
            book: Book::new(agent, standing, announce),
            words: Words::new(agent),
        }
    }

    pub(crate) fn agent(&self) -> &str {
        self.words.agent()
    }

    pub(crate) fn words(&self) -> &Words {
        &self.words
    }

    pub(crate) fn status(&self) -> &[String] {
        self.book.status()
    }

    pub(crate) fn header(&self) -> HeaderLine {
        self.book.header()
    }

    pub(crate) fn link(&self) -> &'static str {
        self.book.link()
    }

    pub(crate) fn enter(
        &mut self,
        line: Zeroizing<String>,
        now: u64,
        conv: &mut Conversation,
    ) -> Entered {
        self.book.enter(line, now, conv)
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
    }

    pub(crate) fn unseen(&mut self, unseen: BoardUnseen, conv: &mut Conversation) {
        self.book.unseen(unseen, conv);
    }

    pub(crate) fn tick(&mut self, now: u64, conv: &mut Conversation) -> bool {
        self.book.tick(now, conv)
    }

    pub(crate) fn stop(&mut self, line: &str, conv: &mut Conversation) {
        self.book.stop(line, conv);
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
