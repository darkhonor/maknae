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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn a_small_notice_does_not_overtake_a_large_one_that_waits() {
        use crate::book::Failure;
        use crate::Untrusted;
        let mut conv = Conversation::new(3 * 64, 64);
        let report = conv.push_report(Who(0), 1, false, &"r".repeat(64)).unwrap();
        let mut unsaid = Unsaid::new();
        let large = Notice::ReadFailed(Failure::NotSent(Untrusted::from("w".repeat(65).as_str())));
        unsaid.say(&mut conv, None, large);
        unsaid.say(&mut conv, None, Notice::NoTasks);
        assert_eq!(unsaid.waiting(), 2);
        assert_eq!(conv.last(), Some(report), "nothing was pushed");
        conv.seen(report, report);
        assert!(unsaid.drain(&mut conv));
        assert_eq!(unsaid.waiting(), 0);
        let last = conv.last().unwrap();
        assert_eq!(conv.body(last), Some(crate::Body::Notice(Notice::NoTasks)));
        assert_eq!(last.get(), report.get() + 2, "the large one was said first");
    }

    #[test]
    fn past_the_bound_one_line_says_the_rest_were_not_shown_every_time_it_fills() {
        let mut conv = Conversation::new(64 * 16, 64);
        let mut unsaid = Unsaid::new();
        for round in 0..2 {
            let full = conv
                .push_report(Who(0), 1, false, &"r".repeat(64 * 16))
                .unwrap();
            for n in 0..12 {
                unsaid.say(&mut conv, Some(Who(n)), Notice::NoSuchTask(n.into()));
            }
            assert_eq!(unsaid.waiting(), UNSAID_CAP + 1, "{round}");
            assert!(!unsaid.drain(&mut conv), "{round}");
            conv.seen(full, full);
            assert!(unsaid.drain(&mut conv), "{round}");
            assert_eq!(unsaid.waiting(), 0, "{round}");
            let mut said = Vec::new();
            let mut at = conv.first();
            while let Some(id) = at {
                said.push((conv.who(id), conv.body(id)));
                at = conv.next(id);
            }
            let kept = (0..8).map(|n| (n, Notice::NoSuchTask(n.into())));
            let want: Vec<_> = kept
                .chain([(8, Notice::MoreNotShown)])
                .map(|(n, notice)| (Some(Who(n)), Some(crate::Body::Notice(notice))))
                .collect();
            assert_eq!(said, want, "{round}");
        }
    }
}
