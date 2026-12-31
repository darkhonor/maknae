use super::{
    Answer, Asked, Book, Failure, Held, Link, Numbers, Op, Plan, Standing, Task, COLLECT_IDLE_MS,
    COLLECT_OPEN_MS,
};
use crate::notice::Notice;
use crate::store::{Conversation, EntryId, Who};
use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;
use maknae_proto::{TaskCursor, TaskRef, TaskReportView, TaskState, TaskView};

/// A report in the conversation whose acknowledgement has not been answered `Ok`.
struct Placed {
    task: TaskRef,
    cursor: u64,
    id: EntryId,
    retry_at: u64,
    /// An acknowledgement went out and no answer said whether it was applied.
    unanswered: bool,
}

/// The re-read after a submit of unknown outcome, looking for the one task it may have made.
struct Adopting {
    upto: Option<u64>,
    /// The tasks had been read when the submit went out.
    read: bool,
    /// How many tasks the book had numbered then.
    numbered: usize,
    found: Option<TaskView>,
    more: bool,
}

/// The report plan of a session over several agents: a report is read by
/// naming its task, and every acknowledgement names the one task whose report
/// was seen.
pub(crate) struct Named {
    placed: VecDeque<Placed>,
    not_before: u64,
    /// No acknowledgement goes out before this, after one was refused.
    acks_after: u64,
    relist: bool,
    listed_upto: Option<u64>,
    inbox: bool,
    page: Option<(u32, bool)>,
    adopting: Option<Adopting>,
}

impl Named {
    pub(super) fn poll_from(&self, oldest_shown: Option<u64>) -> Option<u64> {
        let from = match oldest_shown {
            Some(oldest) => oldest.checked_sub(1),
            None => self.listed_upto,
        };
        match (&self.adopting, from) {
            (None, from) => from,
            (Some(adopting), Some(from)) => adopting.upto.map(|upto| upto.min(from)),
            (Some(_), None) => None,
        }
    }

    pub(super) fn idle(&mut self, now: u64) {
        self.not_before = now + COLLECT_IDLE_MS;
    }

    /// A list of the tasks failed: it is asked again, no sooner than [`COLLECT_IDLE_MS`].
    pub(super) fn list_failed(&mut self, now: u64) {
        self.idle(now);
        self.relist = true;
    }

    pub(super) fn placed(&mut self, report: &TaskReportView, id: EntryId) {
        self.placed.push_back(Placed {
            task: report.task.clone(),
            cursor: report.cursor.seq(),
            id,
            retry_at: 0,
            unanswered: false,
        });
    }

    pub(super) fn adopting(&self) -> bool {
        self.adopting.is_some()
    }

    pub(super) fn unacknowledged(&self) -> bool {
        !self.placed.is_empty()
    }

    fn holds(&self, task: &TaskRef, cursor: u64) -> bool {
        self.placed
            .iter()
            .any(|p| p.task == *task && p.cursor == cursor)
    }
}

/// A session task whose report is at the kernel for this session to read.
fn wanted(task: &Task, held: &VecDeque<Held>) -> bool {
    task.here
        && !task.placed
        && !task.gone
        && matches!(task.state(), Some(TaskState::Reported | TaskState::Closed))
        && !held.iter().any(|h| h.report.task == task.task)
}

impl Book {
    /// A book for one agent of a session over several, numbering from `numbers`.
    /// Its typed queue holds only what [`Book::act`] queues.
    pub(crate) fn named(standing: Standing, who: Who, numbers: Numbers) -> Book {
        let mut book = Book::new(standing, false);
        book.queue.clear();
        book.who = who;
        book.numbers = numbers;
        book.plan = Plan::Named(Named {
            placed: VecDeque::new(),
            not_before: 0,
            acks_after: 0,
            relist: false,
            listed_upto: None,
            inbox: false,
            page: None,
            adopting: None,
        });
        book
    }

    pub(crate) fn set_standing(&mut self, standing: Standing) {
        self.standing = standing;
    }

    pub(crate) fn has(&self, number: u32) -> bool {
        self.task_index(number).is_some()
    }

    /// The front of the typed queue, taken into flight.
    pub(crate) fn next_typed(&mut self) -> Option<Op> {
        if self.flight.is_some() || self.stopped {
            return None;
        }
        let (op, asked) = self.queue.pop_front()?;
        self.flight = Some(asked);
        Some(op)
    }

    /// The background verb due now, if any: a list, an acknowledgement, a
    /// report read (`reads`), an inbox page (`reads`), or a poll (`polls`).
    pub(crate) fn next_due(
        &mut self,
        now: u64,
        conv: &Conversation,
        reads: bool,
        polls: bool,
    ) -> Option<Op> {
        if self.flight.is_some() || self.stopped {
            return None;
        }
        let Plan::Named(named) = &mut self.plan else {
            return None;
        };
        if now >= named.not_before && (named.relist || !self.list_read) {
            named.relist = false;
            self.flight = Some(Asked::ListAll { opening: true });
            return Some(Op::ListAll);
        }
        if let Some(p) = named
            .placed
            .iter()
            .filter(|_| now >= named.acks_after)
            .find(|p| now >= p.retry_at && conv.was_seen(p.id))
        {
            let (task, cursor) = (p.task.clone(), p.cursor);
            self.flight = Some(Asked::Ack {
                task: task.clone(),
                cursor,
            });
            return Some(Op::Collect {
                after: Some(TaskCursor::from_seq(cursor)),
                task: Some(task),
            });
        }
        if reads && self.held.is_empty() {
            let read = self.tasks.iter().find(|t| wanted(t, &self.held));
            if let Some(task) = read.filter(|_| now >= named.not_before) {
                self.flight = Some(Asked::Read);
                return Some(Op::Collect {
                    after: None,
                    task: Some(task.task.clone()),
                });
            }
            if named.inbox && named.placed.is_empty() {
                self.flight = Some(Asked::Inbox);
                return Some(Op::Collect {
                    after: None,
                    task: None,
                });
            }
        }
        if !polls {
            return None;
        }
        let shown = self.tasks.iter().any(Task::shown);
        self.poll(now, shown)
    }

    /// The agent's waiting reports are read, a page at a time.
    pub(crate) fn inbox(&mut self) {
        if let Plan::Named(named) = &mut self.plan {
            named.inbox = true;
        }
    }

    /// The tasks are read again now, whatever the last refusal.
    pub(crate) fn relist(&mut self) {
        if let Plan::Named(named) = &mut self.plan {
            named.relist = true;
            named.not_before = 0;
        }
    }

    /// Reports at the kernel this session holds or will read itself: held,
    /// placed with no acknowledgement gone unanswered, or wanted.
    pub(crate) fn owed(&self) -> u32 {
        let placed = match &self.plan {
            Plan::Named(named) => named.placed.iter().filter(|p| !p.unanswered).count(),
            Plan::Cursor(_) => 0,
        };
        let wanted = self.tasks.iter().filter(|t| wanted(t, &self.held)).count();
        u32::try_from(self.held.len() + placed + wanted).unwrap_or(u32::MAX)
    }

    /// Session tasks whose report is at the kernel for this session to read.
    pub(crate) fn reported(&self) -> usize {
        self.tasks.iter().filter(|t| wanted(t, &self.held)).count()
    }

    /// Since the last call: the reports inbox pages newly brought, and whether
    /// more follow the last one.
    pub(crate) fn take_inbox_page(&mut self) -> Option<(u32, bool)> {
        match &mut self.plan {
            Plan::Named(named) => named.page.take(),
            Plan::Cursor(_) => None,
        }
    }

    pub(super) fn named_done(
        &mut self,
        asked: Asked,
        answer: Result<Answer, Failure>,
        now: u64,
        conv: &mut Conversation,
    ) {
        let answer = match answer {
            Ok(Answer::Reports(page)) => Ok(page),
            Ok(_) => {
                self.connection = Link::Unreadable;
                self.say(conv, Notice::UnexpectedAnswer);
                Err(Failure::Unreadable)
            }
            Err(e) => Err(e),
        };
        let Plan::Named(named) = &mut self.plan else {
            return;
        };
        match (asked, answer) {
            (Asked::Ack { task, cursor }, Ok(page)) => {
                self.take_reports(page.entries, false, now, conv);
                if let Plan::Named(named) = &mut self.plan {
                    named
                        .placed
                        .retain(|p| !(p.task == task && p.cursor == cursor));
                }
            }
            (Asked::Ack { task, cursor }, Err(e)) => {
                let refused = matches!(e, Failure::Refused { .. });
                if let Some(at) = named
                    .placed
                    .iter()
                    .position(|p| p.task == task && p.cursor == cursor)
                {
                    let p = &mut named.placed[at];
                    p.retry_at = now
                        + if refused {
                            COLLECT_IDLE_MS
                        } else {
                            COLLECT_OPEN_MS
                        };
                    p.unanswered |= !refused && e.unknown();
                    if refused {
                        let p = named.placed.remove(at);
                        named.placed.extend(p);
                    }
                }
                if refused {
                    named.acks_after = now + COLLECT_IDLE_MS;
                    if core::mem::take(&mut named.inbox) {
                        self.say(conv, Notice::InboxFailed(e));
                    }
                }
            }
            (Asked::Read, Ok(page)) if page.entries.is_empty() => {
                named.idle(now);
                named.relist = true;
            }
            (Asked::Read, Ok(page)) => {
                self.take_reports(page.entries, false, now, conv);
            }
            (Asked::Read, Err(_)) => named.idle(now),
            (Asked::Inbox, Ok(page)) => {
                let more = page.next.is_some();
                let fresh = self.take_reports(page.entries, true, now, conv);
                if let Plan::Named(named) = &mut self.plan {
                    let before = named.page.map_or(0, |(n, _)| n);
                    named.page = Some((before.saturating_add(fresh), more));
                    named.inbox &= more && fresh > 0;
                }
            }
            (Asked::Inbox, Err(e)) => {
                named.inbox = false;
                self.say(conv, Notice::InboxFailed(e));
            }
            (_, _) => {}
        }
    }

    /// Holds each report not already held or placed, then places what fits;
    /// the count newly held.
    fn take_reports(
        &mut self,
        entries: Vec<TaskReportView>,
        by_inbox: bool,
        now: u64,
        conv: &mut Conversation,
    ) -> u32 {
        let mut fresh = 0u32;
        for report in entries {
            let cursor = report.cursor.seq();
            let held = self
                .held
                .iter()
                .any(|h| h.report.task == report.task && h.report.cursor.seq() == cursor);
            let placed = matches!(&self.plan, Plan::Named(n) if n.holds(&report.task, cursor));
            if held || placed {
                continue;
            }
            let here = self
                .index_of(&report.task)
                .is_some_and(|at| self.tasks[at].here);
            self.held.push_back(Held {
                report,
                away: by_inbox && !here,
            });
            fresh = fresh.saturating_add(1);
        }
        self.place(now, conv);
        fresh
    }

    /// A submit's outcome is unknown: the next whole read looks for its task.
    pub(super) fn lost_submit(&mut self) {
        match &mut self.plan {
            Plan::Cursor(_) => self.adopt = true,
            Plan::Named(named) => {
                named.adopting = Some(Adopting {
                    upto: named.listed_upto,
                    read: self.list_read,
                    numbered: self.tasks.len(),
                    found: None,
                    more: false,
                });
            }
        }
    }

    /// Views of one page of a list or a poll; `first` when it starts a read.
    pub(super) fn listing(&mut self, views: &[TaskView], first: bool) {
        let Plan::Named(named) = &mut self.plan else {
            return;
        };
        let newest = views.iter().map(|v| v.cursor.seq()).max();
        named.listed_upto = named.listed_upto.max(newest);
        let Some(adopting) = &mut named.adopting else {
            return;
        };
        if first {
            adopting.found = None;
            adopting.more = false;
        }
        for view in views {
            let past = adopting.upto.is_none_or(|upto| view.cursor.seq() > upto);
            let open = matches!(
                view.state,
                TaskState::Queued | TaskState::Working | TaskState::Held
            );
            let before = self
                .tasks
                .iter()
                .enumerate()
                .any(|(at, t)| t.task == view.task && (at < adopting.numbered || t.mine));
            if !past || before || !(adopting.read || open) {
                continue;
            }
            match &adopting.found {
                None => adopting.found = Some(view.clone()),
                Some(found) if found.task != view.task => adopting.more = true,
                Some(_) => {}
            }
        }
    }

    /// A whole read over the tasks listed after `from` has ended: a known task
    /// it no longer holds is gone, and a session task whose report this
    /// session never read was read elsewhere.
    pub(super) fn listed_whole(
        &mut self,
        from: Option<u64>,
        listed: &BTreeSet<TaskRef>,
        now: u64,
        conv: &mut Conversation,
    ) {
        for at in 0..self.tasks.len() {
            let task = &self.tasks[at];
            let in_range = task.cursor().is_some_and(|c| from.is_none_or(|f| c > f));
            if !in_range || listed.contains(&task.task) {
                continue;
            }
            let elsewhere = wanted(task, &self.held);
            let number = task.number;
            if task.shown() || elsewhere {
                self.tasks[at].gone = true;
            }
            if elsewhere {
                self.say(conv, Notice::ReadElsewhere(number));
            }
        }
        let Plan::Named(named) = &mut self.plan else {
            return;
        };
        if let Some(Adopting {
            found: Some(view),
            more: false,
            ..
        }) = named.adopting.take()
        {
            match self.index_of(&view.task) {
                Some(at) => {
                    self.tasks[at].mine = true;
                    self.tasks[at].here = true;
                }
                None => {
                    self.number(view.task.clone(), None, now, true);
                    self.update(view, now, conv);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::{Action, Entered, COLLECT_OPEN_MS};
    use crate::store::Body;
    use alloc::sync::Arc;
    use core::sync::atomic::AtomicU32;
    use maknae_proto::{SecretText, TaskId, TaskPage, TaskReportPage};
    use zeroize::Zeroizing;

    const ME: Who = Who(2);
    const REFUSED: Failure = Failure::Refused {
        outcome_unknown: true,
    };
    const LOST: Failure = Failure::Unreachable { maybe_sent: true };
    const MINUTE: u64 = 60_000;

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

    fn report(n: u8, seq: u64, text: &str) -> TaskReportView {
        TaskReportView {
            task: task(n),
            agent: "hobi".into(),
            close: None,
            text: SecretText::from(Zeroizing::new(text.into())),
            at_secs: 0,
            cursor: TaskCursor::from_seq(seq),
        }
    }

    fn reports(entries: Vec<TaskReportView>, next: Option<u64>) -> Result<Answer, Failure> {
        Ok(Answer::Reports(TaskReportPage {
            entries,
            next: next.map(TaskCursor::from_seq),
        }))
    }

    fn page(entries: Vec<TaskView>) -> Result<Answer, Failure> {
        Ok(Answer::Page(TaskPage {
            entries,
            next: None,
        }))
    }

    fn tasks(entries: Vec<TaskView>) -> Result<Answer, Failure> {
        Ok(Answer::Tasks(entries))
    }

    /// An op without its text, to compare and keep.
    #[derive(Clone, PartialEq, Eq, Debug)]
    enum Kind {
        Collect {
            after: Option<u64>,
            task: Option<TaskRef>,
        },
        Poll(Option<u64>),
        ListAll,
        Typed,
    }

    fn kind(op: &Op) -> Kind {
        match op {
            Op::Collect { after, task } => Kind::Collect {
                after: after.as_ref().map(TaskCursor::seq),
                task: task.clone(),
            },
            Op::Poll { after } => Kind::Poll(after.as_ref().map(TaskCursor::seq)),
            Op::ListAll => Kind::ListAll,
            Op::Submit { .. }
            | Op::Add { .. }
            | Op::Stop { .. }
            | Op::Drop { .. }
            | Op::Status { .. }
            | Op::StopAll => Kind::Typed,
        }
    }

    fn read(n: u8) -> Kind {
        Kind::Collect {
            after: None,
            task: Some(task(n)),
        }
    }

    fn ack(n: u8, seq: u64) -> Kind {
        Kind::Collect {
            after: Some(seq),
            task: Some(task(n)),
        }
    }

    const INBOX: Kind = Kind::Collect {
        after: None,
        task: None,
    };

    struct Run {
        book: Book,
        conv: Conversation,
        now: u64,
        reads: bool,
        polls: bool,
    }

    impl Run {
        fn named(numbers: Numbers, conv: Conversation) -> Run {
            Run {
                book: Book::named(Standing::Enrolled, ME, numbers),
                conv,
                now: 0,
                reads: true,
                polls: true,
            }
        }

        fn opened(views: Vec<TaskView>) -> Run {
            Run::opened_in(views, Numbers::default(), Conversation::new(1 << 20, 4096))
        }

        fn opened_in(views: Vec<TaskView>, numbers: Numbers, conv: Conversation) -> Run {
            let mut run = Run::named(numbers, conv);
            assert_eq!(run.next(), Some(Kind::ListAll));
            run.answer(tasks(views));
            run
        }

        fn due(&mut self) -> Option<Op> {
            self.book
                .next_due(self.now, &self.conv, self.reads, self.polls)
        }

        fn next_op(&mut self) -> Option<Op> {
            match self.book.next_typed() {
                Some(op) => Some(op),
                None => self.due(),
            }
        }

        fn next(&mut self) -> Option<Kind> {
            self.next_op().as_ref().map(kind)
        }

        fn answer(&mut self, answer: Result<Answer, Failure>) {
            self.book.done(answer, self.now, &mut self.conv);
        }

        fn act(&mut self, action: Action) {
            assert_eq!(
                self.book.act(action, self.now, &mut self.conv),
                Entered::Stay
            );
        }

        fn submit(&mut self, n: u8, seq: u64) {
            self.act(Action::Submit {
                text: Zeroizing::new("tidy".into()),
            });
            assert_eq!(self.next(), Some(Kind::Typed));
            self.answer(Ok(Answer::Submitted(
                view(n, seq, TaskState::Queued),
                vec![],
            )));
        }

        /// A submit whose answer never came.
        fn lose_submit(&mut self) {
            self.act(Action::Submit {
                text: Zeroizing::new("tidy".into()),
            });
            assert_eq!(self.next(), Some(Kind::Typed));
            self.answer(Err(REFUSED));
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

        fn task_of(&self, n: u8) -> &Task {
            let at = self.book.index_of(&task(n)).unwrap();
            &self.book.tasks[at]
        }

        fn number_of(&self, n: u8) -> u32 {
            self.task_of(n).number
        }

        fn entries(&self) -> Vec<(Option<Who>, Body)> {
            let mut out = Vec::new();
            let mut at = self.conv.first();
            while let Some(id) = at {
                out.push((self.conv.who(id), self.conv.body(id).unwrap()));
                at = self.conv.next(id);
            }
            out
        }

        fn notices(&self) -> Vec<Notice> {
            self.entries()
                .into_iter()
                .filter_map(|(_, body)| match body {
                    Body::Notice(notice) => Some(notice),
                    _ => None,
                })
                .collect()
        }

        fn reports_shown(&self) -> Vec<u32> {
            self.entries()
                .into_iter()
                .filter_map(|(_, body)| match body {
                    Body::Report { task, .. } | Body::Closed { task, .. } => Some(task),
                    _ => None,
                })
                .collect()
        }

        /// Every op due from now until `until`, every `step` ms, each answered by `answer`.
        fn run_until(
            &mut self,
            until: u64,
            step: u64,
            mut answer: impl FnMut(&Kind) -> Result<Answer, Failure>,
        ) -> Vec<Kind> {
            let mut done = Vec::new();
            loop {
                while let Some(op) = self.next_op() {
                    let k = kind(&op);
                    self.answer(answer(&k));
                    done.push(k);
                    assert!(done.len() < 10_000, "no end to the ops");
                }
                if self.now + step > until {
                    return done;
                }
                self.wait(step);
            }
        }
    }

    /// A session task of this run, submitted as `n` with submission `seq`, that
    /// a poll then shows reported.
    fn reported_here(run: &mut Run, n: u8, seq: u64) {
        run.submit(n, seq);
        run.now += 1_000;
        assert!(matches!(run.next(), Some(Kind::Poll(_))));
        run.answer(page(vec![view(n, seq, TaskState::Reported)]));
    }

    /// Session tasks 1 to `n`, submitted in order, that one poll shows reported.
    fn all_reported_here(run: &mut Run, n: u8) {
        for k in 1..=n {
            run.submit(k, u64::from(k));
        }
        run.now += 1_000;
        assert!(matches!(run.next(), Some(Kind::Poll(_))));
        run.answer(page(
            (1..=n)
                .map(|k| view(k, u64::from(k), TaskState::Reported))
                .collect(),
        ));
    }

    #[test]
    fn a_named_book_opens_with_its_task_list_and_no_collect() {
        let mut run = Run::named(Numbers::default(), Conversation::new(1 << 20, 4096));
        assert!(run.book.next_typed().is_none());
        assert_eq!(run.next(), Some(Kind::ListAll));
        assert_eq!(run.next(), None, "one verb in flight");
        run.answer(tasks(vec![view(1, 1, TaskState::Reported)]));
        let later = run.run_until(10 * MINUTE, 500, |k| panic!("{k:?} is due"));
        assert!(later.is_empty());
    }

    #[test]
    fn a_session_tasks_report_is_read_by_a_collect_naming_it() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
    }

    #[test]
    fn the_acknowledgement_names_the_task_and_waits_until_the_report_was_seen() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "done")], None));
        assert_eq!(run.reports_shown(), [1]);
        let unseen = run.run_until(run.now + MINUTE, 250, |k| panic!("{k:?} is due unseen"));
        assert!(unseen.is_empty());
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
        run.answer(reports(vec![], None));
        assert_eq!(run.next(), None);
        assert_eq!(run.book.owed(), 0);
    }

    /// The kernel's reports for one agent, collected as `task.collect` does.
    struct Model {
        reports: Vec<(TaskRef, u64)>,
        views: Vec<TaskView>,
        removed: Vec<(TaskRef, u64)>,
        page: usize,
    }

    impl Model {
        fn answer(&mut self, k: &Kind) -> Result<Answer, Failure> {
            match k {
                Kind::Collect { after, task } => {
                    let of = |t: &TaskRef| task.as_ref().is_none_or(|task| task == t);
                    if let Some(upto) = after {
                        let (gone, kept) = self
                            .reports
                            .iter()
                            .cloned()
                            .partition(|(t, seq)| of(t) && seq <= upto);
                        self.reports = kept;
                        for (t, _) in &gone {
                            self.views.retain(|v| v.task != *t);
                        }
                        self.removed.extend(gone);
                    }
                    let from = after.unwrap_or(0);
                    let all: Vec<_> = self
                        .reports
                        .iter()
                        .filter(|(t, seq)| of(t) && *seq > from)
                        .collect();
                    let next = (all.len() > self.page).then(|| all[self.page - 1].1);
                    let entries = all
                        .iter()
                        .take(self.page)
                        .map(|(t, seq)| TaskReportView {
                            task: t.clone(),
                            ..report(0, *seq, "text")
                        })
                        .collect();
                    reports(entries, next)
                }
                Kind::Poll(after) => page(
                    self.views
                        .iter()
                        .filter(|v| after.is_none_or(|a| v.cursor.seq() > a))
                        .cloned()
                        .collect(),
                ),
                Kind::ListAll => tasks(self.views.clone()),
                Kind::Typed => panic!("typed"),
            }
        }
    }

    #[test]
    fn no_collect_without_a_task_ever_carries_a_cursor() {
        let others = [(11, 2), (12, 3), (13, 4)];
        let mut model = Model {
            reports: others.iter().map(|&(n, seq)| (task(n), seq)).collect(),
            views: others
                .iter()
                .map(|&(n, seq)| view(n, seq, TaskState::Reported))
                .collect(),
            removed: vec![],
            page: 2,
        };
        let mut run = Run::named(Numbers::default(), Conversation::new(1 << 20, 4096));
        let mut log = run.run_until(1_000, 500, |k| model.answer(k));
        run.submit(1, 20);
        model.views.push(view(1, 20, TaskState::Working));
        run.book.inbox();
        log.extend(run.run_until(run.now + 2_000, 500, |k| model.answer(k)));
        model.views.retain(|v| v.task != task(1));
        model.views.push(view(1, 20, TaskState::Reported));
        model.reports.push((task(1), 5));
        log.extend(run.run_until(run.now + 1_500, 500, |k| model.answer(k)));
        for _ in 0..40 {
            log.extend(run.run_until(run.now + 500, 500, |k| model.answer(k)));
            run.draw_all();
        }
        assert!(log.contains(&INBOX), "{log:?}");
        assert!(log.contains(&read(1)), "{log:?}");
        for k in &log {
            if let Kind::Collect { after, task: None } = k {
                assert_eq!(*after, None, "{log:?}");
            }
        }
        assert!(
            model.reports.is_empty(),
            "every report was read and acknowledged"
        );
        assert_eq!(run.reports_shown().len(), 4);
    }

    #[test]
    fn another_sessions_report_is_not_read_numbered_or_listed_until_the_inbox_is_asked() {
        let mut run = Run::opened(vec![view(5, 5, TaskState::Reported)]);
        assert!(run.book.tasks.is_empty());
        assert!(run.book.tasks().is_empty());
        assert!(!run.book.animating());
        let quiet = run.run_until(MINUTE, 500, |k| panic!("{k:?} is due"));
        assert!(quiet.is_empty());
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(vec![report(5, 3, "done")], None));
        let n = run.number_of(5);
        assert_eq!(n, 1);
        assert_eq!(
            run.entries().last().map(|(_, b)| b.clone()),
            Some(Body::Report {
                task: n,
                away: true
            })
        );
    }

    fn other_reports(n: u8) -> Model {
        Model {
            reports: (1..=n).map(|k| (task(10 + k), u64::from(k))).collect(),
            views: (1..=n)
                .map(|k| view(10 + k, u64::from(k), TaskState::Reported))
                .collect(),
            removed: vec![],
            page: 2,
        }
    }

    #[test]
    fn the_next_inbox_page_waits_until_every_report_of_the_last_was_seen_and_acknowledged() {
        let mut model = other_reports(3);
        let mut run = Run::opened(model.views.clone());
        run.book.inbox();
        let first = run.run_until(0, 1, |k| model.answer(k));
        assert_eq!(first, [INBOX]);
        assert_eq!(run.book.take_inbox_page(), Some((2, true)));
        assert_eq!(run.book.take_inbox_page(), None);
        assert_eq!(run.book.owed(), 2);
        let unseen = run.run_until(MINUTE, 500, |k| model.answer(k));
        assert!(unseen.is_empty(), "{unseen:?}");
        let one = run.conv.first().unwrap();
        run.conv.seen(one, one);
        let first_seen = run.run_until(run.now + MINUTE, 500, |k| model.answer(k));
        assert_eq!(first_seen, [ack(11, 1)]);
        run.draw_all();
        let rest = run.run_until(run.now + MINUTE, 500, |k| model.answer(k));
        assert_eq!(rest, [ack(12, 2), INBOX]);
        assert_eq!(run.book.take_inbox_page(), Some((1, false)));
        assert_eq!(run.reports_shown(), [1, 2, 3]);
    }

    #[test]
    fn a_report_an_inbox_page_repeats_is_placed_once() {
        let mut run = Run::opened_in(vec![], Numbers::default(), Conversation::new(3 * 256, 256));
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(
            vec![
                report(11, 1, &"a".repeat(600)),
                report(12, 2, &"b".repeat(200)),
            ],
            Some(2),
        ));
        assert_eq!(run.reports_shown(), [1]);
        assert_eq!(run.book.reports_waiting(), 1);
        let first = run.conv.last().unwrap().get();
        run.draw_all();
        assert_eq!(run.next(), Some(ack(11, 1)));
        run.answer(reports(
            vec![report(11, 1, "a"), report(12, 2, "b")],
            Some(2),
        ));
        assert_eq!(run.book.reports_waiting(), 0);
        let last = run.conv.last().unwrap();
        assert_eq!(last.get(), first + 1, "one entry more: each placed once");
        assert_eq!(
            run.conv.body(last),
            Some(Body::Report {
                task: 2,
                away: true
            })
        );
        run.draw_all();
        assert_eq!(run.next(), Some(ack(12, 2)));
        run.answer(reports(vec![report(12, 2, "b")], None));
        run.book.tick(run.now, &mut run.conv);
        assert_eq!(
            run.conv.last(),
            Some(last),
            "the acknowledged one is not placed again"
        );
        assert_eq!(run.book.take_inbox_page(), Some((2, true)));
    }

    #[test]
    fn an_acknowledgement_of_unknown_outcome_is_sent_again_and_nothing_is_said_or_shown_twice() {
        for lost in [LOST, Failure::Unreadable] {
            let mut run = Run::opened(vec![]);
            reported_here(&mut run, 1, 1);
            assert_eq!(run.next(), Some(read(1)));
            run.answer(reports(vec![report(1, 9, "done")], None));
            run.draw_all();
            let said = run.notices();
            assert_eq!(run.next(), Some(ack(1, 9)));
            run.answer(Err(lost.clone()));
            assert_eq!(
                run.book.owed(),
                0,
                "{lost:?}: the kernel may have applied it"
            );
            let early = run.run_until(run.now + COLLECT_OPEN_MS - 1, 1, |k| panic!("{k:?}"));
            assert!(early.is_empty());
            run.wait(1);
            assert_eq!(run.next(), Some(ack(1, 9)));
            run.answer(Err(REFUSED));
            assert_eq!(run.book.owed(), 0, "{lost:?}: whatever a retry answers");
            run.wait(crate::book::COLLECT_IDLE_MS);
            assert_eq!(run.next(), Some(ack(1, 9)));
            run.answer(reports(vec![], None));
            assert_eq!(run.next(), None);
            assert_eq!(run.notices(), said, "{lost:?}: nothing is said");
            assert_eq!(run.reports_shown(), [1]);
        }
    }

    #[test]
    fn an_acknowledgement_not_sent_is_retried_soon_and_still_counted() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "done")], None));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
        run.answer(Err(Failure::Unreachable { maybe_sent: false }));
        assert_eq!(run.book.owed(), 1);
        run.wait(COLLECT_OPEN_MS - 1);
        assert_eq!(run.next(), None);
        run.wait(1);
        assert_eq!(run.next(), Some(ack(1, 9)));
    }

    #[test]
    fn a_refused_acknowledgement_is_kept_and_not_retried_within_five_seconds() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "done")], None));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
        let said = run.notices();
        run.answer(Err(REFUSED));
        assert_eq!(run.book.owed(), 1, "still held by this session");
        let early = run.run_until(run.now + crate::book::COLLECT_IDLE_MS - 1, 1, |k| {
            panic!("{k:?}")
        });
        assert!(early.is_empty());
        run.wait(1);
        assert_eq!(run.next(), Some(ack(1, 9)));
        assert_eq!(run.notices(), said);
    }

    #[test]
    fn a_report_whose_acknowledgement_is_always_refused_holds_back_none_of_the_others() {
        let mut run = Run::opened(vec![]);
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(
            vec![
                report(1, 1, "one"),
                report(2, 2, "two"),
                report(3, 3, "three"),
            ],
            None,
        ));
        run.draw_all();
        let done = run.run_until(MINUTE, 100, |k| match k {
            k if *k == ack(1, 1) => Err(REFUSED),
            Kind::Collect { after: Some(_), .. } | Kind::Collect { after: None, .. } => {
                reports(vec![], None)
            }
            Kind::Poll(_) => page(vec![]),
            Kind::ListAll => tasks(vec![]),
            other => panic!("{other:?}"),
        });
        for acked in [ack(2, 2), ack(3, 3)] {
            assert!(done.contains(&acked), "{acked:?} never went out: {done:?}");
        }
        assert_eq!(run.book.owed(), 1, "only the refused one is still held");
    }

    #[test]
    fn a_refused_list_or_named_read_is_not_asked_again_within_five_seconds() {
        let mut run = Run::named(Numbers::default(), Conversation::new(1 << 20, 4096));
        let all = run.run_until(MINUTE, 100, |_| Err(REFUSED));
        assert!(all.iter().all(|k| *k == Kind::ListAll), "{all:?}");
        assert!((12..=13).contains(&all.len()), "{}", all.len());

        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        run.polls = false;
        let start = run.now;
        let reads = run.run_until(start + MINUTE, 100, |_| Err(REFUSED));
        assert!(reads.iter().all(|k| *k == read(1)), "{reads:?}");
        assert!((12..=13).contains(&reads.len()), "{}", reads.len());
    }

    #[test]
    fn a_refused_inbox_read_ends_the_inbox_and_says_which_agent() {
        let mut run = Run::opened(vec![view(5, 5, TaskState::Reported)]);
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(Err(REFUSED));
        assert_eq!(
            run.entries().last(),
            Some(&(Some(ME), Body::Notice(Notice::InboxFailed(REFUSED))))
        );
        assert_eq!(run.book.take_inbox_page(), None);
        let later = run.run_until(MINUTE, 500, |k| panic!("{k:?} is due"));
        assert!(later.is_empty());
    }

    #[test]
    fn a_report_that_arrives_after_the_last_inbox_page_is_not_read() {
        let mut model = other_reports(1);
        let mut run = Run::opened(model.views.clone());
        run.book.inbox();
        let read = run.run_until(0, 1, |k| model.answer(k));
        assert_eq!(read, [INBOX]);
        run.draw_all();
        model.reports.push((task(20), 7));
        model.views.push(view(20, 7, TaskState::Reported));
        let later = run.run_until(MINUTE, 500, |k| model.answer(k));
        assert_eq!(later, [ack(11, 1)]);
        assert_eq!(model.reports, [(task(20), 7)]);
    }

    #[test]
    fn an_inbox_page_that_brings_nothing_new_ends_the_inbox() {
        let mut run = Run::opened(vec![]);
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(vec![], Some(4)));
        assert_eq!(run.book.take_inbox_page(), Some((0, true)));
        assert_eq!(run.next(), None);
    }

    fn here(run: &Run, n: u8) -> bool {
        run.book
            .index_of(&task(n))
            .is_some_and(|at| run.book.tasks[at].here)
    }

    #[test]
    fn a_submit_of_unknown_outcome_adopts_its_task_even_when_already_reported_and_no_older_report()
    {
        let mut run = Run::opened(vec![view(5, 7, TaskState::Reported)]);
        run.lose_submit();
        assert_eq!(
            run.next(),
            Some(Kind::Poll(Some(7))),
            "from the newest listed"
        );
        run.answer(page(vec![view(6, 8, TaskState::Reported)]));
        assert!(here(&run, 6), "its own report, already in");
        assert!(run.book.index_of(&task(5)).is_none());
        assert_eq!(run.next(), Some(read(6)));

        let mut run = Run::opened(vec![view(5, 7, TaskState::Reported)]);
        run.lose_submit();
        run.book.relist();
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(tasks(vec![
            view(5, 7, TaskState::Reported),
            view(6, 8, TaskState::Reported),
        ]));
        assert!(here(&run, 6), "a whole list is a re-read too");
        assert!(run.book.index_of(&task(5)).is_none(), "none at or below it");

        for (state, adopted) in [(TaskState::Reported, false), (TaskState::Working, true)] {
            let mut run = Run::named(Numbers::default(), Conversation::new(1 << 20, 4096));
            assert_eq!(run.next(), Some(Kind::ListAll));
            run.answer(Err(Failure::Unreachable { maybe_sent: false }));
            run.lose_submit();
            assert_eq!(run.next(), Some(Kind::Poll(None)));
            run.answer(page(vec![
                view(5, 1, TaskState::Reported),
                view(6, 2, state),
            ]));
            assert_eq!(here(&run, 6), adopted, "never read before: {state:?}");
            assert!(!here(&run, 5));
        }

        let mut run = Run::opened(vec![]);
        run.lose_submit();
        assert_eq!(run.next(), Some(Kind::Poll(None)));
        run.answer(page(vec![
            view(6, 1, TaskState::Working),
            view(7, 2, TaskState::Working),
        ]));
        assert!(
            !here(&run, 6) && !here(&run, 7),
            "two candidates adopt none"
        );

        let mut run = Run::opened(vec![view(4, 2, TaskState::Closed)]);
        run.submit(5, 5);
        run.lose_submit();
        assert_eq!(
            run.next(),
            Some(Kind::Poll(Some(2))),
            "the lost one may sit below"
        );
        run.answer(page(vec![
            view(5, 5, TaskState::Working),
            view(6, 6, TaskState::Working),
        ]));
        assert!(
            here(&run, 5) && here(&run, 6),
            "the one given here is no candidate"
        );
        assert!(run.task_of(6).mine);
    }

    #[test]
    fn a_lost_submit_is_looked_for_across_every_page_of_the_re_read() {
        let mut run = Run::opened(vec![]);
        run.lose_submit();
        assert_eq!(run.next(), Some(Kind::Poll(None)));
        run.answer(Ok(Answer::Page(TaskPage {
            entries: vec![view(6, 1, TaskState::Working)],
            next: Some(TaskCursor::from_seq(1)),
        })));
        assert!(!here(&run, 6), "not before the re-read is whole");
        assert_eq!(run.next(), Some(Kind::Poll(Some(1))));
        run.answer(page(vec![view(7, 2, TaskState::Working)]));
        assert!(!here(&run, 6) && !here(&run, 7));

        let mut run = Run::opened(vec![]);
        run.lose_submit();
        assert_eq!(run.next(), Some(Kind::Poll(None)));
        run.answer(Ok(Answer::Page(TaskPage {
            entries: vec![view(6, 1, TaskState::Working)],
            next: Some(TaskCursor::from_seq(1)),
        })));
        assert_eq!(run.next(), Some(Kind::Poll(Some(1))));
        run.answer(page(vec![view(6, 1, TaskState::Working)]));
        assert!(here(&run, 6), "one task seen twice is one candidate");
    }

    #[test]
    fn a_reported_task_gone_from_the_list_is_said_collected_elsewhere_and_one_still_listed_is_not()
    {
        let idle = crate::book::COLLECT_IDLE_MS;
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        run.polls = false;
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![], None));
        run.wait(idle - 1);
        assert_eq!(run.next(), None);
        run.wait(1);
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(tasks(vec![view(1, 1, TaskState::Reported)]));
        assert!(!run.notices().contains(&Notice::ReadElsewhere(1)));
        assert_eq!(run.next(), Some(read(1)), "still listed: asked again");
        run.answer(reports(vec![], None));
        run.wait(idle);
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(tasks(vec![]));
        assert_eq!(run.notices().last(), Some(&Notice::ReadElsewhere(1)));
        let after = run.run_until(run.now + MINUTE, 500, |k| panic!("{k:?}"));
        assert!(after.is_empty());

        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(Err(REFUSED));
        run.wait(1_000);
        assert_eq!(run.next(), Some(Kind::Poll(Some(0))));
        run.answer(page(vec![]));
        assert_eq!(
            run.notices().last(),
            Some(&Notice::ReadElsewhere(1)),
            "by a poll"
        );

        let mut run = Run::opened(vec![]);
        run.submit(1, 1);
        run.submit(2, 5);
        run.act(Action::Stop { task: Some(1) });
        assert_eq!(run.next(), Some(Kind::Typed));
        run.answer(Ok(Answer::View(view(1, 1, TaskState::Closed))));
        assert_eq!(run.next(), Some(read(1)));
        run.answer(Err(REFUSED));
        run.wait(1_000);
        assert_eq!(run.next(), Some(Kind::Poll(Some(4))));
        run.answer(page(vec![view(2, 5, TaskState::Working)]));
        assert!(
            !run.notices().contains(&Notice::ReadElsewhere(1)),
            "older than the sweep"
        );
        run.book.relist();
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(tasks(vec![view(2, 5, TaskState::Working)]));
        assert_eq!(run.notices().last(), Some(&Notice::ReadElsewhere(1)));

        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        run.polls = false;
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![], None));
        run.wait(idle);
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(tasks(vec![view(1, 1, TaskState::Held)]));
        let held = run.run_until(run.now + MINUTE, 500, |k| panic!("{k:?}"));
        assert!(held.is_empty(), "a held one waits");
        assert!(!run.notices().contains(&Notice::ReadElsewhere(1)));
    }

    #[test]
    fn a_held_report_is_not_said_collected_elsewhere() {
        let mut run = Run::opened_in(vec![], Numbers::default(), Conversation::new(3 * 256, 256));
        all_reported_here(&mut run, 2);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 3, &"a".repeat(700))], None));
        assert_eq!(run.next(), Some(read(2)));
        run.answer(reports(vec![report(2, 4, &"b".repeat(200))], None));
        assert_eq!(run.book.reports_waiting(), 1);
        run.book.relist();
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(tasks(vec![]));
        assert!(!run.notices().contains(&Notice::ReadElsewhere(2)));
        run.draw_all();
        run.book.tick(run.now, &mut run.conv);
        assert_eq!(run.reports_shown().last(), Some(&2));
    }

    #[test]
    fn a_held_session_task_released_later_is_acknowledged_under_the_cursor_on_its_placed_report() {
        let mut run = Run::opened(vec![]);
        run.submit(1, 1);
        run.now += 1_000;
        assert!(matches!(run.next(), Some(Kind::Poll(_))));
        run.answer(page(vec![view(1, 1, TaskState::Held)]));
        let held = run.run_until(run.now + 10_000, 500, |k| match k {
            Kind::Poll(_) => page(vec![view(1, 1, TaskState::Held)]),
            other => panic!("{other:?} while held"),
        });
        assert!(!held.is_empty());
        run.wait(1_000);
        assert!(matches!(run.next(), Some(Kind::Poll(_))));
        run.answer(page(vec![view(1, 1, TaskState::Reported)]));
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "done")], None));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
    }

    #[test]
    fn add_and_stop_make_a_task_a_session_task_and_status_does_not() {
        let open = || {
            Run::opened(vec![
                view(1, 1, TaskState::Working),
                view(2, 2, TaskState::Working),
                view(3, 3, TaskState::Working),
                view(4, 4, TaskState::Working),
            ])
        };
        let mut run = open();
        assert!((1..=4).all(|n| !here(&run, n)));
        let n = |run: &Run, k| Some(run.number_of(k));
        let steps = [
            Action::Add {
                task: n(&run, 1),
                text: Zeroizing::new("more".into()),
            },
            Action::Stop { task: n(&run, 2) },
            Action::Status { task: n(&run, 3) },
            Action::Drop { task: n(&run, 4) },
        ];
        for action in steps {
            run.act(action);
            assert_eq!(run.next(), Some(Kind::Typed));
            run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
        }
        assert!(here(&run, 1) && here(&run, 2));
        assert!(!here(&run, 3) && !here(&run, 4));
        run.wait(1_000);
        assert!(matches!(run.next(), Some(Kind::Poll(_))));
        run.answer(page(
            (1..=4)
                .map(|k| view(k, u64::from(k), TaskState::Reported))
                .collect(),
        ));
        let reads = run.run_until(run.now, 1, |k| match k {
            Kind::Collect { task: Some(t), .. } if *t == task(1) => {
                reports(vec![report(1, 7, "one")], None)
            }
            Kind::Collect { task: Some(t), .. } if *t == task(2) => {
                reports(vec![report(2, 8, "two")], None)
            }
            other => panic!("{other:?}"),
        });
        assert_eq!(reads, [read(1), read(2)]);

        let mut run = open();
        run.act(Action::StopAll);
        assert!((1..=4).all(|k| here(&run, k)), "stop all");
    }

    #[test]
    fn two_books_on_one_numbering_never_share_or_reuse_a_number() {
        let numbers = Numbers::default();
        let conv = || Conversation::new(1 << 20, 4096);
        let mut a = Run::opened_in(vec![], numbers.clone(), conv());
        a.submit(1, 1);
        assert_eq!(a.number_of(1), 1);
        let b = Run::opened_in(
            vec![view(2, 1, TaskState::Working), view(3, 2, TaskState::Held)],
            numbers.clone(),
            conv(),
        );
        assert_eq!((b.number_of(2), b.number_of(3)), (2, 3));
        a.book.inbox();
        assert_eq!(a.next(), Some(INBOX));
        a.answer(reports(vec![report(9, 4, "done")], None));
        assert_eq!(a.number_of(9), 4);
        for n in 1..=5 {
            assert_eq!(a.book.has(n), [1, 4].contains(&n), "a {n}");
            assert_eq!(b.book.has(n), [2, 3].contains(&n), "b {n}");
        }
    }

    #[test]
    fn numbers_stop_at_the_largest() {
        let numbers = Numbers(Arc::new(AtomicU32::new(u32::MAX - 1)));
        assert_eq!(numbers.take(), u32::MAX);
        assert_eq!(numbers.take(), u32::MAX);
        assert_eq!(Numbers::default().take(), 1);
    }

    #[test]
    fn with_reads_off_no_report_is_read_but_a_seen_one_is_still_acknowledged() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "done")], None));
        reported_here(&mut run, 2, 2);
        run.book.inbox();
        run.draw_all();
        run.reads = false;
        run.polls = false;
        assert_eq!(run.next(), Some(ack(1, 9)));
        run.answer(reports(vec![], None));
        let off = run.run_until(run.now + MINUTE, 500, |k| panic!("{k:?}"));
        assert!(off.is_empty());
        run.reads = true;
        assert_eq!(run.next(), Some(read(2)));

        let mut run = Run::opened(vec![view(1, 1, TaskState::Working)]);
        run.polls = false;
        let off = run.run_until(MINUTE, 500, |k| panic!("{k:?}"));
        assert!(off.is_empty(), "no poll with polls off");
        run.polls = true;
        assert_eq!(run.next(), Some(Kind::Poll(Some(0))));
    }

    #[test]
    fn a_report_that_would_push_out_an_unseen_one_waits_and_no_other_read_is_due() {
        let mut run = Run::opened_in(vec![], Numbers::default(), Conversation::new(3 * 256, 256));
        all_reported_here(&mut run, 3);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 4, &"a".repeat(700))], None));
        assert_eq!(run.next(), Some(read(2)));
        run.answer(reports(vec![report(2, 5, &"b".repeat(200))], None));
        assert_eq!(run.book.reports_waiting(), 1);
        run.book.inbox();
        let waiting = run.run_until(run.now + MINUTE, 500, |k| match k {
            Kind::Poll(_) => page(vec![
                view(2, 2, TaskState::Reported),
                view(3, 3, TaskState::Reported),
            ]),
            other => panic!("{other:?} while a report waits"),
        });
        assert!(waiting.iter().all(|k| matches!(k, Kind::Poll(_))));
        assert_eq!(run.reports_shown(), [run.number_of(1)]);
        run.draw_all();
        run.book.tick(run.now, &mut run.conv);
        assert_eq!(run.book.reports_waiting(), 0);
        assert_eq!(run.next(), Some(ack(1, 4)));
    }

    #[test]
    fn a_standing_set_later_decides_what_is_refused() {
        let mut run = Run::opened(vec![]);
        run.book.set_standing(Standing::Removed);
        run.act(Action::Submit {
            text: Zeroizing::new("tidy".into()),
        });
        assert_eq!(run.notices().last(), Some(&Notice::AgentRemoved));
        assert_eq!(run.book.next_typed().map(|op| kind(&op)), None);
    }

    #[test]
    fn halting_stops_every_verb_and_says_nothing() {
        let mut run = Run::opened(vec![view(1, 1, TaskState::Working)]);
        run.act(Action::Submit {
            text: Zeroizing::new("tidy".into()),
        });
        let said = run.notices();
        run.book.halt();
        assert_eq!(run.notices(), said);
        assert!(run.book.stopped());
        assert_eq!(run.book.unsent(), 1);
        assert!(run.book.next_typed().is_none());
        run.now += MINUTE;
        assert!(run.due().is_none());
        run.book.signed_out(&mut run.conv);
        assert_eq!(run.notices(), said, "signed out once stopped: nothing more");
    }

    #[test]
    fn the_typed_queue_goes_out_in_order_one_at_a_time() {
        let mut run = Run::opened(vec![view(1, 1, TaskState::Working)]);
        run.act(Action::Status { task: Some(1) });
        run.act(Action::Stop { task: Some(1) });
        assert!(matches!(run.book.next_typed(), Some(Op::Status { .. })));
        assert!(run.book.next_typed().is_none(), "one in flight");
        assert!(run.due().is_none());
        run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
        assert!(matches!(run.book.next_typed(), Some(Op::Stop { .. })));
    }

    #[test]
    fn an_unexpected_answer_to_a_read_is_said_and_the_read_waits() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        run.polls = false;
        assert_eq!(run.next(), Some(read(1)));
        run.answer(tasks(vec![]));
        assert_eq!(run.notices().last(), Some(&Notice::UnexpectedAnswer));
        assert_eq!(run.book.link(), Link::Unreadable);
        run.wait(crate::book::COLLECT_IDLE_MS - 1);
        assert_eq!(run.next(), None);
        run.wait(1);
        assert_eq!(run.next(), Some(read(1)));
    }

    #[test]
    fn background_reads_in_flight_are_not_held_against_leaving() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        assert_eq!(run.book.unanswered(), 0);
        assert_eq!(run.book.leave(&mut run.conv), Entered::Leave);
        run.answer(reports(vec![report(1, 9, "done")], None));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
        assert_eq!(run.book.unanswered(), 0);
        run.answer(reports(vec![], None));
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        assert_eq!(run.book.unanswered(), 0);
        run.answer(reports(vec![], None));
        run.book.relist();
        assert_eq!(run.next(), Some(Kind::ListAll));
        assert_eq!(run.book.unanswered(), 0);
        run.answer(tasks(vec![]));
        run.act(Action::List);
        assert_eq!(run.next(), Some(Kind::ListAll));
        assert_eq!(run.book.unanswered(), 1, "what was typed counts");
    }

    #[test]
    fn a_newer_report_of_the_same_task_is_placed_and_acknowledged_under_its_own_cursor() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "first")], None));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
        run.answer(reports(vec![report(1, 12, "again")], None));
        assert_eq!(run.reports_shown(), [1, 1]);
        assert_eq!(run.next(), None, "not seen yet");
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 12)));
    }

    #[test]
    fn two_reports_of_one_task_on_a_page_are_each_held_and_acknowledged_on_their_own() {
        let mut run = Run::opened(vec![]);
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(
            vec![report(11, 1, "one"), report(11, 2, "two")],
            None,
        ));
        assert_eq!(run.reports_shown().len(), 2);
        let second = run.conv.last().unwrap();
        run.conv.seen(second, second);
        assert_eq!(run.next(), Some(ack(11, 2)));
        run.answer(Err(REFUSED));
        assert_eq!(run.next(), None, "the refused one waits");
        run.draw_all();
        assert_eq!(
            run.next(),
            None,
            "a refusal holds back every acknowledgement"
        );
        run.wait(COLLECT_IDLE_MS);
        assert_eq!(run.next(), Some(ack(11, 1)));
    }

    #[test]
    fn a_session_tasks_report_that_comes_by_the_inbox_is_placed_once_and_not_as_away() {
        let mut run = Run::opened(vec![]);
        run.submit(1, 1);
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(
            vec![report(11, 2, "theirs"), report(1, 3, "mine")],
            None,
        ));
        let heads: Vec<Body> = run
            .entries()
            .into_iter()
            .map(|(_, body)| body)
            .filter(|body| matches!(body, Body::Report { .. }))
            .collect();
        assert_eq!(
            heads,
            [
                Body::Report {
                    task: run.number_of(11),
                    away: true
                },
                Body::Report {
                    task: 1,
                    away: false
                },
            ]
        );
        run.wait(1_000);
        assert!(!matches!(
            run.next(),
            Some(Kind::Collect { after: None, .. })
        ));
    }

    #[test]
    fn owed_counts_what_is_held_placed_and_wanted() {
        let mut run = Run::opened_in(vec![], Numbers::default(), Conversation::new(3 * 256, 256));
        all_reported_here(&mut run, 3);
        assert_eq!(run.book.owed(), 3, "three wanted");
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 4, &"a".repeat(700))], None));
        assert_eq!(run.next(), Some(read(2)));
        run.answer(reports(vec![report(2, 5, &"b".repeat(200))], None));
        assert_eq!(run.book.reports_waiting(), 1);
        assert_eq!(run.book.owed(), 3, "one placed, one held, one wanted");
    }

    #[test]
    fn a_placed_report_not_yet_acknowledged_keeps_the_book_unsettled() {
        let mut run = Run::opened(vec![]);
        reported_here(&mut run, 1, 1);
        assert!(run.book.settled(false));
        assert_eq!(run.next(), Some(read(1)));
        run.answer(reports(vec![report(1, 9, "done")], None));
        assert!(!run.book.settled(false));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(1, 9)));
        run.answer(reports(vec![], None));
        assert!(run.book.settled(false));
    }

    #[test]
    fn a_task_just_before_the_sweep_start_is_outside_it() {
        let mut run = Run::opened(vec![]);
        run.submit(1, 4);
        run.submit(2, 5);
        run.act(Action::Stop { task: Some(1) });
        assert_eq!(run.next(), Some(Kind::Typed));
        run.answer(Ok(Answer::View(view(1, 4, TaskState::Closed))));
        assert_eq!(run.next(), Some(read(1)));
        run.answer(Err(REFUSED));
        run.wait(1_000);
        assert_eq!(run.next(), Some(Kind::Poll(Some(4))));
        run.answer(page(vec![view(2, 5, TaskState::Working)]));
        assert!(!run.notices().contains(&Notice::ReadElsewhere(1)));
    }

    #[test]
    fn a_shown_task_a_whole_read_no_longer_holds_is_no_longer_shown() {
        let mut run = Run::opened(vec![view(1, 1, TaskState::Working)]);
        assert_eq!(run.book.tasks().len(), 1);
        run.wait(1_000);
        assert_eq!(run.next(), Some(Kind::Poll(Some(0))));
        let said = run.notices();
        run.answer(page(vec![]));
        assert!(run.book.tasks().is_empty());
        assert_eq!(run.notices(), said, "another session's task goes quietly");
    }

    #[test]
    fn a_poll_is_asked_once_a_second_while_a_task_is_open() {
        let mut run = Run::opened(vec![view(1, 1, TaskState::Working)]);
        let polls = run.run_until(10_000, 100, |_| page(vec![view(1, 1, TaskState::Working)]));
        assert_eq!(polls.len(), 11, "at 0 and each second to 10 s: {polls:?}");
    }

    #[test]
    fn a_lost_submit_is_adopted_though_a_later_submit_was_accepted_before_the_re_read() {
        let mut run = Run::opened(vec![]);
        run.lose_submit();
        run.submit(6, 6);
        assert!(matches!(run.next(), Some(Kind::Poll(_))));
        run.answer(page(vec![
            view(5, 5, TaskState::Reported),
            view(6, 6, TaskState::Working),
        ]));
        assert!(here(&run, 5), "the lost one");
        assert!(run.task_of(5).mine);
        assert_eq!(run.next(), Some(read(5)));
    }

    #[test]
    fn a_task_read_by_the_inbox_before_a_lost_submit_is_no_candidate_and_one_read_after_is() {
        let mut run = Run::opened(vec![]);
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(vec![report(9, 3, "older")], None));
        run.draw_all();
        assert_eq!(run.next(), Some(ack(9, 3)));
        run.answer(reports(vec![], None));
        run.lose_submit();
        assert_eq!(run.next(), Some(Kind::Poll(None)));
        run.answer(page(vec![
            view(9, 3, TaskState::Reported),
            view(6, 6, TaskState::Working),
        ]));
        assert!(here(&run, 6), "the lost one");
        assert!(!here(&run, 9), "known before the submit");

        let mut run = Run::opened(vec![]);
        run.lose_submit();
        run.book.inbox();
        assert_eq!(run.next(), Some(INBOX));
        run.answer(reports(vec![report(9, 3, "quick")], None));
        assert_eq!(run.next(), Some(Kind::Poll(None)));
        run.answer(page(vec![view(9, 3, TaskState::Reported)]));
        assert!(
            here(&run, 9),
            "read after the submit: it may be the lost one"
        );
        assert!(run.task_of(9).mine);
    }

    #[test]
    fn polls_refused_after_a_refused_submit_are_asked_at_most_every_five_seconds() {
        for wrong in [false, true] {
            let mut run = Run::opened(vec![]);
            run.lose_submit();
            let start = run.now;
            let polls = run.run_until(start + MINUTE, 100, |_| {
                if wrong {
                    tasks(vec![])
                } else {
                    Err(REFUSED)
                }
            });
            assert!(
                polls.iter().all(|k| matches!(k, Kind::Poll(_))),
                "{polls:?}"
            );
            assert!((12..=13).contains(&polls.len()), "{wrong}: {}", polls.len());
            assert!(run.book.tasks().is_empty());
        }
    }

    fn aimed_at(op: &Op) -> Option<TaskRef> {
        match op {
            Op::Stop { task } | Op::Drop { task } | Op::Add { task, .. } => Some(task.clone()),
            _ => None,
        }
    }

    #[test]
    fn a_command_without_a_number_waits_until_the_last_request_has_one() {
        let steps: [fn(Option<u32>) -> Action; 3] = [
            |task| Action::Stop { task },
            |task| Action::Drop { task },
            |task| Action::Add {
                task,
                text: Zeroizing::new("more".into()),
            },
        ];
        for step in steps {
            let mut run = Run::opened(vec![view(5, 5, TaskState::Working)]);
            let five = run.number_of(5);
            let refused = |run: &mut Run, why: &str| {
                let before = run.book.not_taken();
                let queued = run.book.queued();
                run.act(step(None));
                assert_eq!(run.book.queued(), queued, "{why}: no op");
                assert_eq!(run.book.not_taken(), before + 1, "{why}");
                assert_eq!(run.notices().last(), Some(&Notice::NoNumberYet), "{why}");
            };
            run.act(Action::Submit {
                text: Zeroizing::new("tidy".into()),
            });
            refused(&mut run, "queued");
            assert_eq!(run.next(), Some(Kind::Typed));
            refused(&mut run, "in flight");
            run.act(step(Some(five)));
            assert_eq!(run.book.queued(), 1, "a number: at once");
            run.answer(Ok(Answer::Submitted(view(6, 6, TaskState::Queued), vec![])));
            assert_eq!(
                run.book.next_typed().as_ref().and_then(aimed_at),
                Some(task(5))
            );
            run.answer(Ok(Answer::View(view(5, 5, TaskState::Working))));
            run.act(step(None));
            assert_eq!(
                run.book.next_typed().as_ref().and_then(aimed_at),
                Some(task(6)),
                "the new task"
            );
            run.answer(Ok(Answer::View(view(6, 6, TaskState::Working))));

            run.lose_submit();
            refused(&mut run, "of unknown outcome");
            run.wait(1_000);
            assert!(matches!(run.next(), Some(Kind::Poll(_))));
            run.answer(page(vec![
                view(5, 5, TaskState::Working),
                view(6, 6, TaskState::Working),
                view(7, 7, TaskState::Working),
            ]));
            run.act(step(None));
            assert_eq!(
                run.book.next_typed().as_ref().and_then(aimed_at),
                Some(task(7)),
                "settled"
            );
        }
    }

    #[test]
    fn a_relist_whose_list_fails_is_asked_again_after_five_seconds() {
        let idle = crate::book::COLLECT_IDLE_MS;
        let mut run = Run::opened(vec![]);
        run.book.relist();
        assert_eq!(run.next(), Some(Kind::ListAll));
        run.answer(Err(REFUSED));
        run.wait(idle - 1);
        assert_eq!(run.next(), None);
        run.wait(1);
        assert_eq!(run.next(), Some(Kind::ListAll));
    }

    #[test]
    fn a_list_answered_with_something_else_is_a_failed_list() {
        let idle = crate::book::COLLECT_IDLE_MS;
        let mut run = Run::named(Numbers::default(), Conversation::new(1 << 20, 4096));
        let wrong = |run: &mut Run| {
            assert_eq!(run.next(), Some(Kind::ListAll));
            run.answer(page(vec![]));
            assert_eq!(run.notices().last(), Some(&Notice::UnexpectedAnswer));
            run.wait(idle - 1);
            assert_eq!(run.next(), None);
            run.wait(1);
            assert_eq!(run.next(), Some(Kind::ListAll));
        };
        wrong(&mut run);
        run.answer(tasks(vec![]));
        run.book.relist();
        wrong(&mut run);
    }
}
