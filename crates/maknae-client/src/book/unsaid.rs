use super::UNSAID_CAP;
use crate::notice::Notice;
use crate::store::{Conversation, Who};
use alloc::collections::VecDeque;

/// Notices waiting for room in the conversation.
pub(crate) struct Unsaid {
    queue: VecDeque<(Option<Who>, Notice)>,
    folded: bool,
}

impl Unsaid {
    pub(crate) fn new() -> Unsaid {
        Unsaid {
            queue: VecDeque::with_capacity(UNSAID_CAP + 1),
            folded: false,
        }
    }

    /// A notice the conversation has no room for now is kept and said later.
    pub(crate) fn say(&mut self, conv: &mut Conversation, who: Option<Who>, notice: Notice) {
        if !self.queue.is_empty() || conv.push_notice(who, &notice).is_err() {
            self.defer(who, notice);
        }
    }

    /// Keeps a notice for later, in order; past [`UNSAID_CAP`] the rest are one notice.
    fn defer(&mut self, who: Option<Who>, notice: Notice) {
        if self.queue.len() < UNSAID_CAP {
            self.queue.push_back((who, notice));
        } else if !self.folded {
            self.queue.push_back((who, Notice::MoreNotShown));
            self.folded = true;
        }
    }

    /// Says the waiting notices there is room for now; true when one was said.
    pub(crate) fn drain(&mut self, conv: &mut Conversation) -> bool {
        let mut said = false;
        while let Some((who, notice)) = self.queue.front() {
            if conv.push_notice(*who, notice).is_err() {
                break;
            }
            self.queue.pop_front();
            said = true;
        }
        if self.queue.is_empty() {
            self.folded = false;
        }
        said
    }

    pub(crate) fn waiting(&self) -> usize {
        self.queue.len()
    }
}

#[cfg(test)]
impl Unsaid {
    pub(crate) fn capacity(&self) -> usize {
        self.queue.capacity()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
impl core::fmt::Debug for Unsaid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(&self.queue).finish()
    }
}

#[cfg(test)]
impl<const N: usize> PartialEq<[Notice; N]> for Unsaid {
    fn eq(&self, other: &[Notice; N]) -> bool {
        self.queue.iter().map(|(_, notice)| notice).eq(other)
    }
}
