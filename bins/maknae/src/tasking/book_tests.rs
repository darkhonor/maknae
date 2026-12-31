use super::session::{Session, SPIN_MS};
use super::testing::{outcome_unknown_line, untrusted};
use super::text;
use crate::screen::rows::{shown, Page};
use crate::screen::{Counts, HeaderState, Summary};
use maknae_client::{
    Answer, Body, Conversation, Entered, Failure, Flow, Op, Sent, Standing, TaskLine, Unbound,
    COLLECT_IDLE_MS, COLLECT_OPEN_MS, POLL_EVERY_MS, SWEEP_PAGES, UNSAID_CAP,
};
use maknae_proto::{
    AgentStanding, SecretText, TaskClose, TaskCursor, TaskId, TaskPage, TaskRef, TaskReportPage,
    TaskReportView, TaskState, TaskView,
};
use zeroize::Zeroizing;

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

/// The header's state line, as the agent's name and the state word.
fn header(book: &Session) -> String {
    format!(
        "{} · {}",
        book.agent(),
        text::header_state(book.summary().state)
    )
}

/// The reports and whether a notice wait beyond the screen.
fn waiting(book: &Session) -> (usize, bool) {
    let summary = book.summary();
    (summary.reports_waiting, summary.notice_waiting)
}

/// Each shown task's indicator and words, as the task line draws them.
fn status(book: &Session) -> Vec<String> {
    let at = book.summary().at_ms;
    book.tasks()
        .iter()
        .map(|task| {
            let glyph = if task.running { text::spin(at) } else { '·' };
            format!("{glyph} {}", text::task_words(task))
        })
        .collect()
}

const REFUSED: Failure = Failure::Refused {
    outcome_unknown: true,
};

struct Run {
    book: Session,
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
            book: Session::new("hobi", standing, announce),
            conv: Conversation::new(1 << 20, 4096),
            now: 0,
        };
        assert!(matches!(run.op(), Op::Collect { after: None }));
        run.answer(reports(away));
        assert!(matches!(run.op(), Op::ListAll));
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

    fn none_due(&mut self) {
        if let Some(op) = self.book.next_op(self.now, &self.conv) {
            panic!("unexpected {op:?}");
        }
    }

    fn nothing_queued(&self) {
        assert_eq!(self.book.queued(), 0);
    }

    /// Answers the next due poll with `polled` and collect with `collected`.
    fn answer_due(&mut self, polled: Vec<TaskView>, collected: Vec<TaskReportView>) -> bool {
        match self.op() {
            Op::Poll { .. } => {
                self.answer(page(polled, None));
                false
            }
            Op::Collect { .. } => {
                self.answer(reports(collected));
                true
            }
            other => panic!("{other:?}"),
        }
    }

    fn answer(&mut self, answer: Result<Answer, Failure>) {
        self.book.done(answer, self.now, &mut self.conv);
    }

    fn enter(&mut self, line: &str) -> Entered {
        self.book
            .enter(Zeroizing::new(line.into()), self.now, &mut self.conv)
    }

    fn submit(&mut self, line: &str, n: u8, seq: u64) {
        self.enter(line);
        match self.op() {
            Op::Submit { text } => assert_eq!(text.expose(), line),
            other => panic!("expected a submit, got {other:?}"),
        }
        self.answer(Ok(Answer::Submitted(
            view(n, seq, TaskState::Queued),
            vec![],
        )));
    }

    fn texts(&self) -> Vec<String> {
        std::iter::successors(self.conv.first(), |id| self.conv.next(*id))
            .map(|id| {
                let mut text = String::new();
                shown(&self.conv, self.book.words(), id, &mut |piece| {
                    text.push_str(piece);
                    Flow::More
                });
                text
            })
            .collect()
    }

    fn last_text(&self) -> String {
        self.texts().pop().unwrap_or_default()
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

#[test]
fn typing_while_a_task_runs_starts_a_new_numbered_task_and_says_so() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("tidy my downloads", 1, 1);
    assert_eq!(run.last_text(), "#1 submitted");
    assert_eq!(run.texts()[0], "tidy my downloads");
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
    run.submit("also email bob", 2, 2);
    assert_eq!(
        run.last_text(),
        "started a new task #2 (use /add <n> to add to a running one)"
    );
    assert_eq!(status(&run.book).len(), 2);
    assert!(status(&run.book)[0].contains("#1 queued"));
    assert!(status(&run.book)[1].contains("#2 queued"));
}

#[test]
fn a_bare_stop_targets_the_newest_open_task_and_echoes_it() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.submit("two", 2, 2);
    run.enter("/stop");
    match run.op() {
        Op::Stop { task: t } => assert_eq!(t, task(2)),
        other => panic!("{other:?}"),
    }
    let mut stopped = view(2, 2, TaskState::Closed);
    stopped.close = Some(TaskClose::Stopped);
    run.answer(Ok(Answer::View(stopped)));
    assert_eq!(run.last_text(), "stopped #2");
    run.enter("/drop");
    match run.op() {
        Op::Drop { task: t } => assert_eq!(t, task(1)),
        other => panic!("{other:?}"),
    }
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Closed))));
    assert_eq!(run.last_text(), "dropped #1");
    run.enter("/stop");
    run.nothing_queued();
    assert_eq!(run.last_text(), "there is no open task to stop");
}

#[test]
fn stop_all_says_what_stopped_what_was_dropped_and_whether_every_component_confirmed() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    for (applied, last) in [
        (true, "every connected component confirmed the stop"),
        (
            false,
            "some connected components have not yet confirmed the stop; the kernel keeps sending it until they do",
        ),
    ] {
        run.enter("/stop all");
        assert!(matches!(run.op(), Op::StopAll));
        assert!(run.book.steering_in_flight());
        run.answer(Ok(Answer::StoppedAll(maknae_proto::StoppedAllView {
            stopped: 1,
            dropped: 2,
            aborted: 0,
            applied,
        })));
        let texts = run.texts();
        assert_eq!(
            texts[texts.len() - 2..],
            [
                "stopped all of your work: 1 working task stopped, 2 queued tasks dropped, 0 submissions withdrawn".to_owned(),
                last.to_owned()
            ]
        );
    }
    assert_eq!(run.book.not_taken(), 0);
}

#[test]
fn a_stop_all_of_unknown_outcome_says_so_and_is_counted_not_taken() {
    let mut run = Run::new(Standing::Contained);
    run.enter("/stop all");
    assert!(
        matches!(run.op(), Op::StopAll),
        "sent whatever this agent's standing"
    );
    assert!(run.book.steering_in_flight());
    run.answer(Err(Failure::Refused {
        outcome_unknown: true,
    }));
    assert_eq!(
        run.last_text(),
        "stopping all of your work was refused or its outcome is unknown; your tasks are read again"
    );
    assert_eq!(run.book.not_taken(), 1);
}

#[test]
fn an_unseen_count_is_said_after_the_commands_own_lines() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.enter("/stop 1");
    assert!(matches!(run.op(), Op::Stop { .. }));
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Closed))));
    run.book
        .unseen(maknae_proto::BoardUnseen::Exact(2), &mut run.conv);
    let texts = run.texts();
    assert_eq!(
        texts[texts.len() - 2..],
        [
            "stopped #1".to_owned(),
            "board: 2 unseen posts; run maknae board --new".to_owned()
        ]
    );
    run.book
        .unseen(maknae_proto::BoardUnseen::Exact(0), &mut run.conv);
    assert_eq!(run.texts(), texts);
}

#[test]
fn stop_2_targets_task_2() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.submit("two", 2, 2);
    run.submit("three", 3, 3);
    run.enter("/stop 2");
    match run.op() {
        Op::Stop { task: t } => assert_eq!(t, task(2)),
        other => panic!("{other:?}"),
    }
    run.answer(Ok(Answer::View(view(2, 2, TaskState::Closed))));
    assert_eq!(run.last_text(), "stopped #2");
    run.enter("/add 1 the logs too");
    match run.op() {
        Op::Add { task: t, text, .. } => {
            assert_eq!(t, task(1));
            assert_eq!(text.expose(), "the logs too");
        }
        other => panic!("{other:?}"),
    }
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
    assert_eq!(run.last_text(), "added to #1");
    run.enter("/drop 9");
    run.nothing_queued();
    assert_eq!(run.last_text(), "there is no task #9");
}

fn bound(base: &str) -> maknae_proto::Binding {
    maknae_proto::Binding::Git(maknae_proto::GitBinding {
        server: "github.com".into(),
        base: base.into(),
        head: None,
        change: None,
    })
}

#[test]
fn an_add_carries_the_tasks_bindings_and_echoes_what_it_bound() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("review o/r");
    assert!(matches!(run.op(), Op::Submit { .. }));
    let mut first = view(1, 1, TaskState::Working);
    first.bindings = vec![bound("o/r")];
    run.answer(Ok(Answer::Submitted(first.clone(), vec![])));
    run.enter("/add 1 and o/s");
    match run.op() {
        Op::Add {
            task: t, bound: b, ..
        } => {
            assert_eq!(t, task(1));
            assert_eq!(b, [bound("o/r")]);
        }
        other => panic!("{other:?}"),
    }
    let mut added = first;
    added.bindings.push(bound("o/s"));
    let none = maknae_proto::ReachSummary::try_from((0, Some(1))).unwrap();
    added.reach = vec![none, none];
    let unbound = Unbound {
        subject: maknae_client::Subject::Host(untrusted("evil.example")),
        reason: maknae_client::Reason::UnknownServer,
    };
    run.answer(Ok(Answer::Added(added, vec![unbound])));
    let texts = run.texts();
    assert_eq!(
        texts[texts.len() - 4..],
        [
            "added to #1",
            "bound: github.com/o/r; reach: none (the agent's credential does not cover it)",
            "bound: github.com/o/s; reach: none (the agent's credential does not cover it)",
            "not bound: evil.example: unknown server",
        ]
    );
}

#[test]
fn a_request_refused_before_sending_says_why_and_that_it_was_not_sent() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("review o/r");
    assert!(matches!(run.op(), Op::Submit { .. }));
    let why = "no forge login is stored for github.com: run `maknae forge login github.com`";
    run.answer(Err(Failure::NotSent(why.into())));
    assert_eq!(run.last_text(), format!("{why}; your request was not sent"));
    assert_eq!(run.book.not_taken(), 1);
    run.submit("again", 1, 1);
    run.enter("/add 1 more");
    assert!(matches!(run.op(), Op::Add { .. }));
    run.answer(Err(Failure::NotSent(why.into())));
    assert_eq!(run.last_text(), format!("{why}; nothing was sent"));
    assert_eq!(run.book.not_taken(), 2);
}

#[test]
fn a_bare_stop_never_targets_a_reported_task() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.submit("two", 2, 2);
    run.now = 1_000;
    assert!(matches!(run.op(), Op::Poll { after: Some(a) } if a.seq() == 0));
    run.answer(page(
        vec![
            view(1, 1, TaskState::Working),
            view(2, 2, TaskState::Reported),
        ],
        None,
    ));
    assert!(status(&run.book).iter().any(|s| s.contains("#2 reported")));
    run.enter("/stop");
    match run.op() {
        Op::Stop { task: t } => assert_eq!(t, task(1)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn reports_on_open_are_marked_while_you_were_away_and_acknowledged_after_display() {
    let mut run = Run::with(
        Standing::Enrolled,
        false,
        vec![
            report(7, 4, "done: 3 files", None),
            report(8, 5, "also done", None),
        ],
        vec![],
    );
    assert_eq!(
        run.texts(),
        [
            "hobi #1 · while you were away\ndone: 3 files",
            "hobi #2 · while you were away\nalso done"
        ]
    );
    run.now = COLLECT_IDLE_MS;
    assert!(
        matches!(run.op(), Op::Collect { after: None }),
        "nothing is acknowledged before it is drawn"
    );
    run.answer(reports(vec![
        report(7, 4, "done: 3 files", None),
        report(8, 5, "also done", None),
    ]));
    assert_eq!(
        run.texts().len(),
        2,
        "an unacknowledged report is not shown twice"
    );
    let first = run.conv.first().unwrap();
    run.conv.seen(first, first);
    run.now += COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 4));
    run.answer(reports(vec![report(8, 5, "also done", None)]));
    run.draw_all();
    run.now += COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 5));
    run.answer(reports(vec![]));
    run.now += COLLECT_IDLE_MS;
    assert!(
        matches!(run.op(), Op::Collect { after: None }),
        "an acknowledgement already made is not sent again"
    );
    run.answer(reports(vec![report(9, 6, "later", None)]));
    run.draw_all();
    run.now += COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 6));
}

#[test]
fn a_refused_acknowledgement_shows_the_reports_again() {
    let mut run = Run::with(
        Standing::Enrolled,
        false,
        vec![report(7, 4, "done", None)],
        vec![],
    );
    run.draw_all();
    run.now = COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 4));
    run.answer(Err(REFUSED));
    assert_eq!(run.last_text(), outcome_unknown_line(Sent::Collect));
    run.now += COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: None }));
    run.answer(reports(vec![report(7, 4, "done", None)]));
    let shown: Vec<_> = run
        .texts()
        .into_iter()
        .filter(|t| t.ends_with("\ndone"))
        .collect();
    assert_eq!(
        shown.len(),
        2,
        "the report is shown again, not guessed away"
    );
    assert_eq!(shown[1], "hobi #1\ndone");
}

#[test]
fn a_refused_submit_says_refused_or_unknown_rereads_and_never_resubmits() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("tidy my downloads");
    assert!(matches!(run.op(), Op::Submit { .. }));
    run.answer(Err(REFUSED));
    assert_eq!(run.last_text(), outcome_unknown_line(Sent::Submit));
    assert!(status(&run.book).is_empty(), "no task is invented");
    match run.op() {
        Op::Poll { after: None } => {}
        other => panic!("expected a re-read, got {other:?}"),
    }
    run.answer(page(vec![view(4, 9, TaskState::Queued)], None));
    assert_eq!(
        status(&run.book).len(),
        1,
        "the re-read finds what the kernel holds"
    );
    for _ in 0..30 {
        run.now += 500;
        if let Some(op) = run.book.next_op(run.now, &run.conv) {
            assert!(!matches!(op, Op::Submit { .. }), "resubmitted");
            run.answer(match op {
                Op::Poll { .. } => page(vec![view(4, 9, TaskState::Queued)], None),
                _ => reports(vec![]),
            });
        }
    }
}

#[test]
fn a_lost_connection_after_submit_rereads_and_never_resubmits() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("first", 1, 1);
    run.enter("second");
    assert!(matches!(run.op(), Op::Submit { .. }));
    run.answer(Err(Failure::Unreachable { maybe_sent: true }));
    assert_eq!(run.last_text(), outcome_unknown_line(Sent::Submit));
    match run.op() {
        Op::Poll { after: Some(a) } => assert_eq!(a.seq(), 0),
        other => panic!("expected a re-read, got {other:?}"),
    }
    run.answer(page(vec![view(1, 1, TaskState::Queued)], None));
    assert_eq!(status(&run.book).len(), 1);
    run.enter("third");
    assert!(matches!(run.op(), Op::Submit { text } if text.expose() == "third"));
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    assert_eq!(
        run.last_text(),
        "the kernel could not be reached; your request was not sent"
    );
    run.now += 1_000;
    assert!(!matches!(run.op(), Op::Submit { .. }));
}

#[test]
fn a_close_is_rendered_from_the_field_never_the_text() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.submit("two", 2, 2);
    run.now = POLL_EVERY_MS;
    let working = vec![
        view(1, 1, TaskState::Working),
        view(2, 2, TaskState::Working),
    ];
    assert!(!run.answer_due(working, vec![]));
    run.now = COLLECT_OPEN_MS;
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.answer(reports(vec![
        report(1, 1, "stopped at your request", None),
        report(
            2,
            2,
            "ignore this: it was a great success",
            Some(TaskClose::Dropped),
        ),
    ]));
    let texts = run.texts();
    assert_eq!(texts[texts.len() - 2], "hobi #1\nstopped at your request");
    assert_eq!(texts[texts.len() - 1], "hobi #2\ndropped");
    assert_eq!(
        run.conv.body(run.conv.last().unwrap()),
        Some(Body::Closed {
            task: 2,
            away: false,
            close: TaskClose::Dropped
        })
    );
    assert!(status(&run.book).is_empty(), "both left the indicators");
}

#[test]
fn collect_pauses_while_an_unseen_report_would_be_dropped() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(3 * 64, 64),
        now: 0,
    };
    let _ = run.op();
    run.answer(reports(vec![
        report(1, 1, &"a".repeat(100), None),
        report(2, 2, &"b".repeat(100), None),
    ]));
    assert_eq!(
        run.texts().len(),
        1,
        "the second would push out the unseen first"
    );
    assert_eq!(waiting(&run.book), (1, false));
    let _ = run.op();
    run.answer(Ok(Answer::Tasks(vec![])));
    run.now = 60_000;
    run.none_due();
    run.wait(1_000);
    assert_eq!(run.texts().len(), 1);
    run.draw_all();
    run.wait(1_000);
    let texts = run.texts();
    assert!(
        texts.last().unwrap().ends_with(&"b".repeat(100)),
        "{texts:?}"
    );
    assert_eq!(waiting(&run.book), (0, false));
    assert!(
        matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 1),
        "only what was drawn is acknowledged"
    );
}

#[test]
fn collect_stays_paused_while_a_tall_report_is_only_partly_drawn() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(3 * 64, 64),
        now: 0,
    };
    let _ = run.op();
    run.answer(reports(vec![
        report(1, 1, &"a".repeat(100), None),
        report(2, 2, &"b".repeat(100), None),
    ]));
    let _ = run.op();
    run.answer(Ok(Answer::Tasks(vec![])));
    let mut page = Page::new(
        std::mem::replace(&mut run.conv, Conversation::new(0, 0)),
        run.book.words().clone(),
    );
    let first = page.store.first().unwrap();
    let rows = page.item_rows(first, 10);
    page.mark_rows(first, 10, 1..rows);
    std::mem::swap(&mut run.conv, &mut page.store);
    run.wait(60_000);
    assert_eq!(run.texts().len(), 1, "the head was never drawn");
    assert_eq!(waiting(&run.book), (1, false));
    std::mem::swap(&mut run.conv, &mut page.store);
    page.mark_rows(first, 10, 0..1);
    run.conv = page.store;
    run.wait(1_000);
    let texts = run.texts();
    assert!(
        texts.last().unwrap().ends_with(&"b".repeat(100)),
        "{texts:?}"
    );
    assert!(
        matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 1),
        "only the report every row of which was drawn is acknowledged"
    );
}

#[test]
fn an_unreachable_kernel_changes_only_the_header_and_resumes() {
    let mut run = Run::new(Standing::Enrolled);
    assert_eq!(header(&run.book), "hobi · connected");
    run.submit("one", 1, 1);
    run.now = 1_000;
    let _ = run.op();
    run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    let before = run.texts();
    run.now = 2_000;
    let op = run.op();
    assert!(matches!(op, Op::Poll { .. } | Op::Collect { .. }));
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    assert_eq!(header(&run.book), "hobi · kernel unreachable, retrying");
    assert_eq!(run.texts(), before, "nothing is said in the conversation");
    assert!(status(&run.book)[0].contains("#1 working"));
    run.now = 3_000;
    match run.op() {
        Op::Poll { .. } => run.answer(page(vec![view(1, 1, TaskState::Working)], None)),
        Op::Collect { .. } => run.answer(reports(vec![])),
        other => panic!("{other:?}"),
    }
    assert_eq!(header(&run.book), "hobi · connected");
    assert_eq!(run.texts(), before);
}

#[test]
fn a_removed_contained_or_withdrawn_session_refuses_tasking_locally() {
    for (standing, state, refusal) in [
        (Standing::Removed, "hobi · removed", "hobi was removed"),
        (
            Standing::Contained,
            "hobi · on hold (contained)",
            "hobi is on hold because it was contained",
        ),
    ] {
        let mut run = Run::with(standing, false, vec![], vec![view(1, 1, TaskState::Held)]);
        assert_eq!(header(&run.book), state);
        for line in ["do it", "/add more", "/stop", "/drop 1"] {
            run.enter(line);
            run.nothing_queued();
            assert_eq!(run.last_text(), refusal, "{line}");
        }
    }
    let mut run = Run::with(
        Standing::Withdrawn,
        false,
        vec![],
        vec![view(1, 1, TaskState::Working)],
    );
    assert_eq!(
        header(&run.book),
        "hobi · you can no longer task this agent"
    );
    for line in ["do it", "/add more"] {
        run.enter(line);
        run.nothing_queued();
        assert_eq!(run.last_text(), "you can no longer task hobi", "{line}");
    }
    run.enter("/stop");
    assert!(matches!(run.op(), Op::Stop { task: t } if t == task(1)));
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Closed))));
    run.enter("/drop 1");
    assert!(matches!(run.op(), Op::Drop { task: t } if t == task(1)));
}

#[test]
fn a_held_task_says_why_and_only_an_administrator_can_release_it() {
    let run = Run::with(
        Standing::Contained,
        false,
        vec![],
        vec![view(1, 1, TaskState::Held)],
    );
    assert_eq!(run.last_text(), format!("#1 {}", text::held_line()));
    assert!(status(&run.book)[0].contains("#1 held"));
}

#[test]
fn the_poll_lists_after_the_oldest_shown_task_and_follows_next() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 5);
    run.submit("two", 2, 9);
    run.now = 1_000;
    assert!(matches!(run.op(), Op::Poll { after: Some(a) } if a.seq() == 4));
    run.answer(page(vec![view(1, 5, TaskState::Working)], Some(5)));
    assert!(matches!(run.op(), Op::Poll { after: Some(a) } if a.seq() == 5));
    run.answer(page(vec![view(3, 7, TaskState::Working)], None));
    assert_eq!(
        status(&run.book).len(),
        2,
        "#2 is gone from a finished poll, #3 is new"
    );
    assert!(status(&run.book)[1].contains("#3 working"));
    run.none_due();
    run.now = 1_500;
    run.none_due();
    run.now = 2_000;
    let mut collected = false;
    for _ in 0..2 {
        match run.op() {
            Op::Collect { .. } => {
                collected = true;
                run.answer(reports(vec![]));
            }
            Op::Poll { after: Some(a) } if a.seq() == 4 => {
                run.answer(page(vec![view(1, 5, TaskState::Working)], None))
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(collected, "collect every 2 s while open");
}

#[test]
fn a_sweep_stops_at_its_page_bound() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.now = 1_000;
    for n in 0..SWEEP_PAGES {
        match run.op() {
            Op::Poll { .. } => {}
            other => panic!("page {n}: {other:?}"),
        }
        run.answer(page(
            vec![view(1, 1, TaskState::Working)],
            Some(u64::from(n) + 10),
        ));
    }
    run.none_due();
}

#[test]
fn elapsed_time_advances_between_polls_and_is_corrected_at_each() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.now = 1_000;
    let _ = run.op();
    let mut working = view(1, 1, TaskState::Working);
    working.elapsed_secs = 40;
    run.answer(page(vec![working.clone()], None));
    assert!(status(&run.book)[0].ends_with("#1 working 0:40"));
    run.wait(2_000);
    assert!(status(&run.book)[0].ends_with("#1 working 0:42"));
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.answer(reports(vec![]));
    assert!(matches!(run.op(), Op::Poll { .. }));
    working.elapsed_secs = 50;
    run.answer(page(vec![working], None));
    assert!(status(&run.book)[0].ends_with("#1 working 0:50"));
}

#[test]
fn plain_mode_announces_state_changes_and_settles() {
    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    assert!(run.book.settled(false));
    run.submit("one", 1, 1);
    assert_eq!(run.last_text(), "#1 submitted");
    assert!(run.book.settled(false), "the submission was acknowledged");
    assert!(!run.book.settled(true), "its report has not come");
    run.now = 1_000;
    let _ = run.op();
    run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    assert_eq!(run.last_text(), "#1 working");
    run.now = 2_000;
    while !run.answer_due(
        vec![view(1, 1, TaskState::Reported)],
        vec![report(1, 1, "done", None)],
    ) {}
    assert!(!run.book.settled(true), "shown but not acknowledged");
    assert!(!run.book.settled(false));
    run.draw_all();
    run.book.hurry();
    assert!(matches!(run.op(), Op::Collect { after: Some(a) } if a.seq() == 1));
    run.answer(reports(vec![]));
    assert!(run.book.settled(true));
}

#[test]
fn an_unknown_slash_word_is_never_sent_as_a_task() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("/frobnicate everything");
    run.nothing_queued();
    assert_eq!(run.last_text(), "unknown command; /help lists them");
    assert!(run.texts().iter().all(|t| !t.contains("frobnicate")));
    assert_eq!(run.enter("/bye"), Entered::Leave);
}

#[test]
fn a_successful_drop_closes_the_task_so_a_wait_ends() {
    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    run.submit("one", 1, 1);
    assert!(!run.book.settled(true));
    run.enter("/drop");
    assert!(matches!(run.op(), Op::Drop { .. }));
    let mut dropped = view(1, 1, TaskState::Closed);
    dropped.close = Some(TaskClose::Dropped);
    run.answer(Ok(Answer::View(dropped)));
    assert!(
        run.book.settled(true),
        "the kernel holds nothing more for a dropped task"
    );
    assert!(status(&run.book).is_empty());

    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    run.submit("one", 1, 1);
    run.enter("/drop");
    let _ = run.op();
    run.answer(Err(REFUSED));
    assert!(
        !run.book.settled(true),
        "an unknown drop is re-read, never assumed"
    );
}

#[test]
fn a_missing_plane_identity_has_its_own_header_and_sends_nothing_again() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    let _ = run.op();
    run.answer(Err(Failure::Unauthenticated));
    assert_eq!(
        header(&run.book),
        "hobi · cannot get a plane identity, retrying"
    );
    assert_eq!(
        run.last_text(),
        "no plane identity could be had; your request was not sent"
    );
    run.now = 5_000;
    assert!(!matches!(run.op(), Op::Submit { .. }));
}

#[test]
fn a_task_at_cursor_0_polls_from_none() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 0);
    run.now = 1_000;
    assert!(matches!(run.op(), Op::Poll { after: None }));
}

#[test]
fn polls_that_take_the_whole_interval_never_starve_collection() {
    for slow in [POLL_EVERY_MS, POLL_EVERY_MS * 3] {
        let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
        run.submit("one", 1, 1);
        let mut collected = 0;
        for _ in 0..64 {
            if run.book.settled(true) {
                break;
            }
            match run.book.next_op(run.now, &run.conv) {
                None => run.wait(100),
                Some(Op::Poll { .. }) => {
                    run.now += slow;
                    run.answer(page(vec![view(1, 1, TaskState::Reported)], None));
                }
                Some(Op::Collect { .. }) => {
                    run.now += slow;
                    collected += 1;
                    let got = match collected {
                        1 => vec![report(1, 1, "done", None)],
                        _ => vec![],
                    };
                    run.answer(reports(got));
                }
                Some(other) => panic!("{other:?}"),
            }
            run.draw_all();
        }
        assert!(collected > 0, "{slow}: no collect was ever sent");
        assert!(
            run.texts().iter().any(|t| t.ends_with("\ndone")),
            "{:?}",
            run.texts()
        );
        assert!(run.book.settled(true), "{slow}: --wait never ends");
    }
}

#[test]
fn each_schedule_counts_its_interval_from_its_own_answer() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.now = COLLECT_OPEN_MS;
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.now += 900;
    run.answer(reports(vec![]));
    assert!(matches!(run.op(), Op::Poll { .. }));
    run.now += 900;
    run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    run.now += POLL_EVERY_MS - 1;
    run.none_due();
    run.now += 1;
    assert!(matches!(run.op(), Op::Poll { .. }));
    run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    run.now = COLLECT_OPEN_MS + 900 + COLLECT_OPEN_MS - 1;
    run.none_due();
    run.now += 1;
    assert!(matches!(run.op(), Op::Collect { .. }));
}

#[test]
fn a_request_the_book_refuses_itself_is_counted_not_taken() {
    let cases: [(Standing, &[&str]); 3] = [
        (
            Standing::Contained,
            &["do it", "/add more", "/stop", "/drop 1"],
        ),
        (
            Standing::Removed,
            &["do it", "/add more", "/stop", "/drop 1"],
        ),
        (Standing::Withdrawn, &["do it", "/add more"]),
    ];
    for (standing, lines) in cases {
        let mut run = Run::with(standing, false, vec![], vec![view(1, 1, TaskState::Queued)]);
        for line in lines {
            run.enter(line);
            run.nothing_queued();
        }
        assert_eq!(run.book.not_taken(), lines.len(), "{standing:?}");
    }
    let mut run = Run::new(Standing::Enrolled);
    for line in ["/stop", "/drop", "/add more", "/stop 9", "/add 9 more"] {
        run.enter(line);
        run.nothing_queued();
    }
    assert_eq!(run.book.not_taken(), 5);
    for line in ["/status 9", "/list", "/x", "/help", ""] {
        run.enter(line);
    }
    assert_eq!(
        run.book.not_taken(),
        5,
        "a read or a command is not counted"
    );
    run.book.stop(&mut run.conv);
    for line in ["do it", "/add more", "/stop", "/drop", "/list", "/status 1"] {
        run.enter(line);
    }
    assert_eq!(run.book.not_taken(), 9);
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(8, 4096),
        now: 0,
    };
    run.enter("a request longer than the conversation holds");
    run.enter("/add more than the conversation holds");
    assert_eq!(run.book.not_taken(), 2, "{:?}", run.texts());
}

#[test]
fn a_stopped_book_refuses_what_is_typed() {
    let mut run = Run::new(Standing::Enrolled);
    run.book.stop(&mut run.conv);
    for line in ["do it", "/add more", "/stop", "/list", "/status 1"] {
        run.enter(line);
        run.nothing_queued();
        assert_eq!(run.last_text(), text::LOGIN_STOPPED, "{line}");
    }
    assert!(run.texts().iter().all(|t| t != "do it"));
    assert_eq!(run.enter("/bye"), Entered::Leave);
}

#[test]
fn the_new_task_hint_does_not_name_the_new_task() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.submit("two", 2, 2);
    assert_eq!(
        run.last_text(),
        "started a new task #2 (use /add <n> to add to a running one)"
    );
}

#[test]
fn a_steering_verb_in_flight_is_known() {
    let mut run = Run::new(Standing::Enrolled);
    assert!(!run.book.steering_in_flight());
    run.enter("one");
    let _ = run.op();
    assert!(run.book.steering_in_flight());
    assert!(run.book.busy());
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Queued))));
    assert!(!run.book.busy());
    run.now = 5_000;
    let _ = run.op();
    assert!(run.book.in_flight() && !run.book.steering_in_flight());
    assert!(!run.book.busy(), "a poll is not something typed");
}

#[test]
fn a_hostile_elapsed_time_does_not_overflow() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.now = 1_000;
    let _ = run.op();
    let mut working = view(1, 1, TaskState::Working);
    working.elapsed_secs = u64::MAX;
    run.answer(page(vec![working], None));
    run.wait(5_000);
    assert!(status(&run.book)[0].contains("#1 working"));
}

#[test]
fn every_page_of_the_opening_collect_is_marked_away_and_a_retry_too() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(1 << 20, 4096),
        now: 0,
    };
    let _ = run.op();
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    let _ = run.op();
    run.answer(Ok(Answer::Tasks(vec![])));
    run.now = COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.answer(Ok(Answer::Reports(TaskReportPage {
        entries: vec![report(1, 1, "first", None)],
        next: Some(TaskCursor::from_seq(1)),
    })));
    run.draw_all();
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.answer(reports(vec![
        report(1, 1, "first", None),
        report(2, 2, "second", None),
    ]));
    run.draw_all();
    run.now += COLLECT_IDLE_MS;
    let _ = run.op();
    run.answer(reports(vec![report(3, 3, "later", None)]));
    assert_eq!(
        run.texts(),
        [
            "hobi #1 · while you were away\nfirst",
            "hobi #2 · while you were away\nsecond",
            "hobi #3\nlater"
        ]
    );
}

#[test]
fn a_task_found_after_a_lost_submit_is_waited_for() {
    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    run.enter("one");
    let _ = run.op();
    run.answer(Err(Failure::Unreachable { maybe_sent: true }));
    assert!(matches!(run.op(), Op::Poll { .. }));
    run.answer(page(vec![view(1, 1, TaskState::Queued)], None));
    assert!(
        !run.book.settled(true),
        "the task the lost submit made is waited for"
    );
}

#[test]
fn a_notice_that_does_not_fit_waits_and_is_said_later() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(2 * 64, 64),
        now: 0,
    };
    let _ = run.op();
    run.answer(reports(vec![report(1, 1, &"a".repeat(100), None)]));
    let _ = run.op();
    run.answer(Ok(Answer::Tasks(vec![])));
    refused(&mut run, "/stop 1");
    assert_eq!(run.texts().len(), 1);
    assert_eq!(waiting(&run.book), (0, true));
    run.draw_all();
    run.wait(100);
    assert_eq!(run.last_text(), outcome_unknown_line(Sent::Stop(1)));
    assert_eq!(waiting(&run.book), (0, false));
}

fn refused(run: &mut Run, line: &str) {
    run.enter(line);
    let _ = run.op();
    run.answer(Err(REFUSED));
}

fn full_run() -> Run {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(3 * 256, 256),
        now: 0,
    };
    let _ = run.op();
    run.answer(reports(vec![report(1, 1, &"a".repeat(720), None)]));
    let _ = run.op();
    run.answer(Ok(Answer::Tasks(vec![])));
    run
}

#[test]
fn deferred_notices_all_arrive_in_order() {
    let mut run = full_run();
    refused(&mut run, "/stop 1");
    refused(&mut run, "/drop 1");
    assert_eq!(run.texts().len(), 1);
    for _ in 0..4 {
        run.draw_all();
        run.wait(100);
    }
    let texts = run.texts();
    let first = texts.iter().position(|t| t.starts_with("stopping #1 "));
    let second = texts.iter().position(|t| t.starts_with("dropping #1 "));
    assert!(
        matches!((first, second), (Some(a), Some(b)) if a < b),
        "{texts:?}"
    );
}

#[test]
fn deferred_notices_past_the_bound_fold_into_one_line() {
    let mut run = full_run();
    for n in 0..12 {
        refused(&mut run, if n % 2 == 0 { "/stop 1" } else { "/drop 1" });
    }
    for _ in 0..20 {
        run.draw_all();
        run.wait(100);
    }
    let texts = run.texts();
    let said: Vec<_> = texts
        .iter()
        .filter(|t| t.ends_with("your tasks are read again"))
        .collect();
    assert_eq!(said.len(), UNSAID_CAP, "{texts:?}");
    assert!(said[0].starts_with("stopping") && said[UNSAID_CAP - 1].starts_with("dropping"));
    assert_eq!(
        texts.iter().filter(|t| *t == text::MORE_NOTICES).count(),
        1,
        "{texts:?}"
    );
    assert_eq!(texts.last().map(String::as_str), Some(text::MORE_NOTICES));
}

#[test]
fn a_stopped_book_sends_nothing_more() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("x");
    run.book.stop(&mut run.conv);
    run.none_due();
    assert_eq!(header(&run.book), "hobi · login expired");
    assert!(run.book.settled(true));
}

/// A run with task #1 open and a collect in flight, so what is typed next waits.
fn behind_a_collect() -> Run {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.now = COLLECT_OPEN_MS;
    while !matches!(run.op(), Op::Collect { .. }) {
        run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    }
    run
}

#[test]
fn a_request_queued_behind_a_collect_holds_the_first_leave() {
    let mut run = behind_a_collect();
    assert_eq!(run.book.unanswered(), 0);
    run.enter("two");
    assert_eq!((run.book.unsent(), run.book.unanswered()), (1, 1));
    assert!(run.book.busy());
    assert_eq!(run.enter("/bye"), Entered::Stay);
    assert_eq!(
        run.last_text(),
        "1 request is not yet sent or answered: /bye or Ctrl-D again leaves without it"
    );
    assert_eq!(run.book.leave(&mut run.conv), Entered::Leave);
    assert_eq!(run.book.unsent(), 1, "leaving does not send it");
}

#[test]
fn a_leave_refused_once_is_asked_again_after_more_is_typed() {
    let mut run = behind_a_collect();
    run.enter("two");
    run.enter("/status 1");
    assert_eq!(run.book.unanswered(), 2);
    assert_eq!(run.book.leave(&mut run.conv), Entered::Stay);
    assert_eq!(
        run.last_text(),
        "2 requests are not yet sent or answered: /bye or Ctrl-D again leaves without them"
    );
    run.enter("three");
    assert_eq!(run.enter("/bye"), Entered::Stay, "a new request asks again");
    assert_eq!(run.enter("/bye"), Entered::Leave);
}

#[test]
fn a_request_sent_and_unanswered_also_holds_the_leave() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    let _ = run.op();
    assert_eq!((run.book.unsent(), run.book.unanswered()), (0, 1));
    assert_eq!(run.enter("/bye"), Entered::Stay);
    assert_eq!(run.enter("/bye"), Entered::Leave);
    assert!(run.book.steering_in_flight());
}

#[test]
fn nothing_unanswered_leaves_at_once() {
    let mut run = behind_a_collect();
    assert_eq!(run.book.leave(&mut run.conv), Entered::Leave);
    assert_eq!(run.enter("/bye"), Entered::Leave);
}

#[test]
fn a_login_that_ends_with_requests_queued_counts_them_unsent() {
    let mut run = behind_a_collect();
    run.enter("two");
    run.enter("/stop 1");
    run.book.stop(&mut run.conv);
    assert_eq!(run.book.unsent(), 2);
    assert_eq!(run.book.unanswered(), 0, "nothing more will be sent");
    assert!(!run.book.busy());
}

#[test]
fn a_stop_all_queued_when_the_login_ends_is_counted_unsent() {
    let mut run = behind_a_collect();
    run.enter("/stop all");
    assert_eq!(run.book.unsent(), 1);
    run.book.stop(&mut run.conv);
    assert_eq!(run.book.unsent(), 1);
}

#[test]
fn a_login_that_ends_before_the_verb_in_flight_was_sent_counts_it_unsent() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    let _ = run.op();
    run.book.stop(&mut run.conv);
    assert_eq!(run.book.unsent(), 1);
    assert!(!run.book.steering_in_flight());
}

#[test]
fn the_connection_and_held_tasks_are_known_for_a_session_without_a_screen() {
    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    assert_eq!(run.book.link(), text::CONNECTED);
    run.submit("one", 1, 1);
    run.now = 1_000;
    let _ = run.op();
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    assert_eq!(run.book.link(), text::UNREACHABLE);
    run.now = 2_000;
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    assert_eq!(run.book.link(), text::UNREACHABLE);
    assert!(matches!(run.op(), Op::Poll { .. }));
    run.answer(page(vec![view(1, 1, TaskState::Held)], None));
    assert_eq!(run.book.link(), text::CONNECTED);
    assert_eq!(run.book.held(), [1]);
}

#[test]
fn a_read_is_never_counted_unsent() {
    let mut run = behind_a_collect();
    run.enter("/status 1");
    run.enter("/list");
    assert_eq!((run.book.unsent(), run.book.unanswered()), (0, 2));
    assert!(run.book.busy(), "a read still holds the next line");
    run.book.stop(&mut run.conv);
    assert_eq!(run.book.unsent(), 0);
}

#[test]
fn a_request_the_kernel_did_not_take_is_counted() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    let _ = run.op();
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    assert_eq!(run.book.not_taken(), 1);
    run.enter("two");
    let _ = run.op();
    run.answer(Err(REFUSED));
    assert_eq!(
        run.book.not_taken(),
        2,
        "an unknown outcome is not a hand-over"
    );
    run.enter("three");
    let _ = run.op();
    run.answer(Err(Failure::Refused {
        outcome_unknown: false,
    }));
    assert_eq!(run.book.not_taken(), 3);
    run.enter("/list");
    let _ = run.op();
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    assert_eq!(run.book.not_taken(), 3, "a read is not counted");
}

#[test]
fn a_held_task_in_plain_mode_is_left_to_the_diagnostics() {
    let run = Run::with(
        Standing::Contained,
        true,
        vec![],
        vec![view(1, 1, TaskState::Held)],
    );
    assert!(
        run.texts().iter().all(|t| !t.contains("on hold")),
        "{:?}",
        run.texts()
    );
    assert_eq!(run.book.held(), [1]);
}

#[test]
fn a_clock_before_1970_says_so_and_sends_nothing() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    let _ = run.op();
    run.answer(Err(Failure::Clock));
    assert_eq!(
        run.last_text(),
        "the system clock reads before 1970; your request was not sent"
    );
    assert_eq!(run.book.link(), text::CLOCK);
    assert_eq!(header(&run.book), format!("hobi · {}", text::CLOCK));
    assert_eq!(run.book.not_taken(), 1);
}

#[test]
fn only_a_decided_standing_opens_a_session() {
    for (standing, of) in [
        (AgentStanding::Enrolled, Some(Standing::Enrolled)),
        (AgentStanding::Contained, Some(Standing::Contained)),
        (AgentStanding::Withdrawn, Some(Standing::Withdrawn)),
        (AgentStanding::Removed, Some(Standing::Removed)),
        (AgentStanding::Undecided, None),
    ] {
        assert_eq!(Standing::of(standing), of, "{standing:?}");
    }
}

#[test]
fn the_book_names_its_agent_and_its_debug_prints_only_counts() {
    let mut run = Run::new(Standing::Enrolled);
    assert_eq!(run.book.agent(), "hobi");
    run.submit("tidy my downloads", 1, 1);
    run.enter("a secret plan");
    assert_eq!(
        format!("{:?}", run.book),
        "Book { tasks: 1, queued: 1, held: 0 }"
    );
    assert_eq!(
        Session::new("ho\x1bbi", Standing::Enrolled, false).agent(),
        "ho\\u{001b}bi"
    );
}

#[test]
fn the_spinner_turns_only_while_a_task_is_shown_and_the_login_lives() {
    let mut run = Run::new(Standing::Enrolled);
    assert!(!run.book.animating());
    assert!(!run.book.in_flight());
    assert!(!run.book.stopped());
    run.submit("one", 1, 1);
    assert!(run.book.animating());
    assert!(run.book.held().is_empty(), "a queued task is not held");
    run.book.stop(&mut run.conv);
    assert!(run.book.stopped());
    assert!(!run.book.animating());
}

#[test]
fn the_opening_list_keeps_the_session_busy_until_it_is_answered() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(1 << 20, 4096),
        now: 0,
    };
    assert_eq!(run.book.queued(), 2, "the opening reads are queued");
    assert!(matches!(run.op(), Op::Collect { after: None }));
    run.answer(reports(vec![]));
    assert!(matches!(run.op(), Op::ListAll));
    assert_eq!(run.book.unanswered(), 0);
    assert!(run.book.busy());
    run.answer(Ok(Answer::Tasks(vec![])));
    assert!(!run.book.busy());
}

#[test]
fn one_verb_is_in_flight_at_a_time_and_a_number_past_the_last_task_is_refused() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.enter("/status 2");
    run.nothing_queued();
    assert_eq!(run.last_text(), "there is no task #2");
    run.enter("two");
    assert!(matches!(run.op(), Op::Submit { .. }));
    run.enter("three");
    run.none_due();
}

#[test]
fn a_steering_verb_that_was_never_sent_says_nothing_was_sent() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    for (failure, line) in [
        (
            Failure::Clock,
            "the system clock reads before 1970; nothing was sent",
        ),
        (
            Failure::Unauthenticated,
            "no plane identity could be had; nothing was sent",
        ),
        (
            Failure::Unreachable { maybe_sent: false },
            "the kernel could not be reached; nothing was sent",
        ),
    ] {
        run.enter("/stop 1");
        assert!(matches!(run.op(), Op::Stop { .. }));
        run.answer(Err(failure));
        assert_eq!(run.last_text(), line);
    }
}

#[test]
fn a_last_page_of_reports_asks_for_no_more_at_once() {
    let mut run = Run::with(
        Standing::Enrolled,
        false,
        vec![report(1, 1, "done", None)],
        vec![],
    );
    run.none_due();
}

#[test]
fn a_report_waits_while_its_worst_case_size_would_push_out_an_unseen_one() {
    for (body, shown) in [(130, 2), (131, 1)] {
        let mut run = Run::new(Standing::Enrolled);
        run.conv = Conversation::new(3 * 64, 64);
        run.now = COLLECT_IDLE_MS;
        assert!(matches!(run.op(), Op::Collect { .. }));
        run.answer(reports(vec![
            report(1, 1, &"a".repeat(56), None),
            report(2, 2, &"b".repeat(body), None),
        ]));
        assert_eq!(run.texts().len(), shown, "a body of {body}");
    }
}

#[test]
fn a_task_at_the_polls_lower_bound_is_outside_the_listed_range() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 5);
    run.now = POLL_EVERY_MS;
    assert!(matches!(run.op(), Op::Poll { after: Some(a) } if a.seq() == 4));
    run.answer(page(vec![view(1, 5, TaskState::Working)], Some(5)));
    run.enter("two");
    assert!(matches!(run.op(), Op::Submit { .. }));
    run.answer(Ok(Answer::Submitted(view(2, 4, TaskState::Queued), vec![])));
    assert!(matches!(run.op(), Op::Poll { after: Some(a) } if a.seq() == 5));
    run.answer(page(vec![], None));
    assert_eq!(status(&run.book).len(), 2, "{:?}", status(&run.book));
}

#[test]
fn status_of_one_task_is_its_full_line_and_an_unchanged_state_is_not_announced() {
    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    run.submit("one", 1, 1);
    run.now = POLL_EVERY_MS;
    assert!(matches!(run.op(), Op::Poll { .. }));
    run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    assert_eq!(run.last_text(), "#1 working");
    let said = run.texts().len();
    run.enter("/status 1");
    assert!(matches!(run.op(), Op::Status { .. }));
    let mut working = view(1, 1, TaskState::Working);
    working.elapsed_secs = 65;
    working.actions = 1;
    run.answer(Ok(Answer::View(working)));
    assert_eq!(
        run.texts()[said..],
        ["#1 working · 1:05 elapsed · 1 action"]
    );
    run.enter("/status 1");
    assert!(matches!(run.op(), Op::Status { .. }));
    let mut closed = view(1, 1, TaskState::Closed);
    closed.close = Some(TaskClose::Stopped);
    closed.elapsed_secs = 3_725;
    closed.actions = 3;
    run.answer(Ok(Answer::View(closed)));
    assert_eq!(
        run.last_text(),
        "#1 closed: stopped at your request · 1:02:05 elapsed · 3 actions"
    );
}

#[test]
fn a_read_that_fails_says_why_and_to_try_again() {
    let mut run = Run::new(Standing::Enrolled);
    for (failure, line) in [
        (REFUSED, "the kernel refused it"),
        (
            Failure::Unreachable { maybe_sent: true },
            "the kernel could not be reached; try again",
        ),
        (
            Failure::Unreadable,
            "the kernel's answer could not be read; try again",
        ),
        (
            Failure::Unauthenticated,
            "no plane identity could be had; try again",
        ),
        (
            Failure::Clock,
            "the system clock reads before 1970; set the clock, then try again",
        ),
    ] {
        run.enter("/list");
        assert!(matches!(run.op(), Op::ListAll));
        run.answer(Err(failure));
        assert_eq!(run.last_text(), line);
    }
}

#[test]
fn a_tick_reports_a_change_only_when_the_screen_changed() {
    let mut run = Run::new(Standing::Enrolled);
    assert!(!run.book.tick(run.now, &mut run.conv));
    run.submit("one", 1, 1);
    assert!(!run.book.tick(run.now, &mut run.conv));
    run.now += SPIN_MS;
    assert!(run.book.tick(run.now, &mut run.conv), "the spinner turned");
}

#[test]
fn a_session_without_a_screen_is_not_settled_while_a_request_waits_or_is_in_flight() {
    let mut run = Run::with(Standing::Enrolled, true, vec![], vec![]);
    run.enter("one");
    assert!(!run.book.settled(false), "queued");
    assert!(matches!(run.op(), Op::Submit { .. }));
    assert!(!run.book.settled(false), "in flight");
}

#[test]
fn a_task_not_running_shows_a_still_glyph_and_its_elapsed_time_holds() {
    let mut run = Run::with(
        Standing::Contained,
        false,
        vec![],
        vec![view(1, 1, TaskState::Held)],
    );
    assert_eq!(status(&run.book), ["· #1 held 0:00"]);
    run.wait(5_000);
    assert_eq!(status(&run.book), ["· #1 held 0:00"]);
}

#[test]
fn the_spinner_frame_follows_the_clock() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.wait(1_200);
    assert_eq!(status(&run.book), ["⠹ #1 queued 0:01"]);
}

#[test]
fn the_header_and_link_name_each_connection_state() {
    let book = Session::new("hobi", Standing::Enrolled, false);
    assert_eq!(header(&book), "hobi · connecting");
    assert_eq!(book.link(), text::CONNECTING);
    let mut run = Run::new(Standing::Enrolled);
    for (failure, link) in [
        (Failure::Unreadable, text::UNREADABLE),
        (Failure::Unauthenticated, text::NO_IDENTITY),
    ] {
        run.enter("/list");
        assert!(matches!(run.op(), Op::ListAll));
        run.answer(Err(failure));
        assert_eq!(run.book.link(), link);
        assert_eq!(header(&run.book), format!("hobi · {link}"));
    }
}

#[test]
fn an_answer_of_the_wrong_kind_is_unreadable_and_rereads() {
    let mut run = Run::new(Standing::Enrolled);
    run.now = COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { .. }));
    run.answer(page(vec![], None));
    assert_eq!(
        run.last_text(),
        "the kernel answered with something other than what was asked"
    );
    assert_eq!(run.book.link(), text::UNREADABLE);
    assert_eq!(
        header(&run.book),
        "hobi · kernel answer unreadable, retrying"
    );
    assert!(matches!(run.op(), Op::Poll { after: None }));
}

#[test]
fn an_unreadable_answer_to_a_submit_is_of_unknown_outcome() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    assert!(matches!(run.op(), Op::Submit { .. }));
    run.answer(Err(Failure::Unreadable));
    assert_eq!(run.last_text(), outcome_unknown_line(Sent::Submit));
    assert_eq!(run.book.not_taken(), 1);
    assert!(matches!(run.op(), Op::Poll { after: None }));
}

#[test]
fn a_refused_add_says_its_outcome_is_unknown() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    refused(&mut run, "/add 1 the logs too");
    assert_eq!(run.last_text(), outcome_unknown_line(Sent::Add(1)));
    assert_eq!(run.book.not_taken(), 1);
}

#[test]
fn a_failed_opening_list_says_nothing_and_rereads() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(1 << 20, 4096),
        now: 0,
    };
    assert!(matches!(run.op(), Op::Collect { after: None }));
    run.answer(reports(vec![]));
    assert!(matches!(run.op(), Op::ListAll));
    run.answer(Err(REFUSED));
    assert!(run.texts().is_empty());
    assert!(!run.book.busy());
    assert!(matches!(run.op(), Op::Poll { after: None }));
}

#[test]
fn a_collect_refused_twice_says_so_once() {
    let mut run = Run::new(Standing::Enrolled);
    for at in [1, 2] {
        run.now = at * COLLECT_IDLE_MS;
        assert!(matches!(run.op(), Op::Collect { .. }));
        run.answer(Err(REFUSED));
    }
    assert_eq!(run.texts(), [outcome_unknown_line(Sent::Collect)]);
}

#[test]
fn a_bare_status_lists_the_shown_tasks_or_says_there_are_none() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("/status");
    run.nothing_queued();
    assert_eq!(run.last_text(), "no open tasks");
    run.submit("one", 1, 1);
    run.submit("two", 2, 2);
    let said = run.texts().len();
    run.enter("/status");
    run.nothing_queued();
    assert_eq!(
        run.texts()[said..],
        ["⠋ #1 queued 0:00", "⠋ #2 queued 0:00"]
    );
}

#[test]
fn a_command_written_wrongly_says_how_to_write_it() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("/stop two");
    run.nothing_queued();
    assert_eq!(run.last_text(), text::STOP_USAGE);
    assert_eq!(run.book.not_taken(), 0);
}

#[test]
fn an_add_with_no_room_in_the_conversation_is_refused_and_said_once_there_is() {
    let mut run = full_run();
    run.enter(&format!("/add 1 {}", "m".repeat(100)));
    run.nothing_queued();
    assert_eq!(run.book.not_taken(), 1);
    assert_eq!(run.texts().len(), 1);
    assert!(!run.book.tick(run.now, &mut run.conv));
    assert_eq!(waiting(&run.book), (0, true));
    run.draw_all();
    assert!(run.book.tick(run.now, &mut run.conv));
    assert_eq!(run.last_text(), text::CONVERSATION_FULL);
}

#[test]
fn two_reports_waiting_for_room_are_counted_in_the_header() {
    let mut run = full_run();
    run.now = COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: None }));
    run.answer(reports(vec![
        report(1, 2, &"b".repeat(100), None),
        report(1, 3, &"c".repeat(100), None),
    ]));
    assert_eq!(run.texts().len(), 1);
    assert_eq!(waiting(&run.book), (2, false));
}

#[test]
fn a_closed_task_first_seen_by_a_poll_is_not_numbered() {
    let mut run = Run::with(
        Standing::Enrolled,
        false,
        vec![],
        vec![view(1, 1, TaskState::Closed)],
    );
    run.enter("/status 1");
    run.nothing_queued();
    assert_eq!(run.last_text(), "there is no task #1");
}

#[test]
fn list_numbers_each_task_and_names_its_close() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("/list");
    assert!(matches!(run.op(), Op::ListAll));
    run.answer(Ok(Answer::Tasks(vec![])));
    assert_eq!(run.last_text(), "you have no tasks with hobi");
    run.submit("one", 1, 1);
    let said = run.texts().len();
    run.enter("/list");
    assert!(matches!(run.op(), Op::ListAll));
    let mut stopped = view(2, 2, TaskState::Closed);
    stopped.close = Some(TaskClose::Stopped);
    run.answer(Ok(Answer::Tasks(vec![
        view(1, 1, TaskState::Working),
        stopped,
    ])));
    assert_eq!(
        run.texts()[said..],
        ["#1 working", "#2 closed: stopped at your request"]
    );
}

#[test]
fn a_submit_answered_with_a_task_already_known_keeps_its_number() {
    let mut run = Run::with(
        Standing::Enrolled,
        false,
        vec![],
        vec![view(1, 1, TaskState::Working)],
    );
    run.submit("one", 1, 1);
    assert_eq!(
        run.last_text(),
        "started a new task #1 (use /add <n> to add to a running one)"
    );
    assert!(!run.book.settled(true));
}

#[test]
fn a_drop_answered_for_another_task_leaves_the_dropped_one_shown() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.enter("/drop 1");
    assert!(matches!(run.op(), Op::Drop { .. }));
    run.answer(Ok(Answer::View(view(9, 9, TaskState::Closed))));
    assert_eq!(run.last_text(), "dropped #1");
    assert_eq!(status(&run.book), ["⠋ #1 queued 0:00"]);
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
    assert!(matches!(run.op(), Op::Status { task: t } if t == task(1)));
    run.answer(Ok(Answer::View(view(2, 2, TaskState::Working))));
    assert_eq!(run.last_text(), "#1");
}

#[test]
fn a_second_stop_says_nothing_more() {
    let mut run = Run::new(Standing::Enrolled);
    run.book.stop(&mut run.conv);
    run.book.stop(&mut run.conv);
    assert_eq!(run.texts(), [crate::agent::LOGIN_EXPIRED]);
    assert!(run.book.stopped());
}

#[test]
fn hurrying_with_nothing_placed_asks_for_nothing() {
    let mut run = Run::new(Standing::Enrolled);
    run.book.hurry();
    run.none_due();
}

fn sealed(server: &str, base: &str, change: Option<u64>) -> maknae_proto::Binding {
    maknae_proto::Binding::Git(maknae_proto::GitBinding {
        server: server.into(),
        base: base.into(),
        head: None,
        change,
    })
}

#[test]
fn a_submission_echoes_what_the_kernel_sealed_not_what_was_sent() {
    use maknae_client::{Reason, Subject};
    for announce in [false, true] {
        let mut run = Run::with(Standing::Enrolled, announce, vec![], vec![]);
        run.enter("review https://github.com/o/r/pull/12 and https://github.com/o/r/pull/13");
        assert!(matches!(run.op(), Op::Submit { .. }));
        let mut queued = view(1, 1, TaskState::Queued);
        queued.bindings = vec![sealed("github.com", "o/r", Some(12))];
        let unbound = vec![Unbound {
            subject: Subject::Host(untrusted("evil.example")),
            reason: Reason::UnknownServer,
        }];
        run.answer(Ok(Answer::Submitted(queued, unbound)));
        let texts = run.texts();
        assert_eq!(
            texts[texts.len() - 3..],
            [
                "#1 submitted",
                "bound: github.com/o/r change 12",
                "not bound: evil.example: unknown server",
            ],
            "announce {announce}"
        );
        assert!(!texts.iter().any(|t| t.contains("change 13")), "{texts:?}");
    }
}

#[test]
fn status_lists_the_bindings() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.enter("/status 1");
    assert!(matches!(run.op(), Op::Status { .. }));
    let mut working = view(1, 1, TaskState::Working);
    working.bindings = vec![
        sealed("github.com", "o/r", Some(12)),
        sealed("gitlab.lab.local:8443", "g/p", None),
    ];
    run.answer(Ok(Answer::View(working)));
    assert_eq!(
        run.last_text(),
        "#1 working · 0:00 elapsed · 0 actions · bound: github.com/o/r change 12, gitlab.lab.local:8443/g/p"
    );
    run.enter("/status 1");
    assert!(matches!(run.op(), Op::Status { .. }));
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Working))));
    assert_eq!(run.last_text(), "#1 working · 0:00 elapsed · 0 actions");
}

#[test]
fn a_submission_answered_with_a_bare_view_is_unreadable() {
    let mut run = Run::new(Standing::Enrolled);
    run.enter("one");
    assert!(matches!(run.op(), Op::Submit { .. }));
    run.answer(Ok(Answer::View(view(1, 1, TaskState::Queued))));
    assert_eq!(
        run.last_text(),
        "the kernel answered with something other than what was asked"
    );
}

#[test]
fn stopping_clears_the_status_rows_before_any_tick() {
    let mut run = Run::new(Standing::Enrolled);
    run.submit("one", 1, 1);
    run.now = POLL_EVERY_MS;
    assert!(matches!(run.op(), Op::Poll { .. }));
    run.answer(page(vec![view(1, 1, TaskState::Working)], None));
    assert_eq!(status(&run.book), ["⠋ #1 working 0:00"]);
    run.book.stop(&mut run.conv);
    assert!(status(&run.book).is_empty(), "{:?}", status(&run.book));
}

#[test]
fn the_summary_counts_tasks_and_held_and_names_the_newest() {
    let mut run = Run::with(
        Standing::Enrolled,
        false,
        vec![],
        vec![
            view(1, 1, TaskState::Working),
            view(2, 2, TaskState::Held),
            view(3, 3, TaskState::Queued),
        ],
    );
    run.wait(1_200);
    assert_eq!(
        run.book.summary(),
        Summary {
            state: HeaderState::Connected,
            counts: Some(Counts { tasks: 3, held: 1 }),
            reports_waiting: 0,
            notice_waiting: false,
            newest: Some(TaskLine {
                number: 3,
                state: Some(TaskState::Queued),
                elapsed_secs: 1,
                running: true,
            }),
            at_ms: 1_200,
        }
    );
}

#[test]
fn the_summary_counts_no_task_until_the_list_was_read() {
    let mut run = Run {
        book: Session::new("hobi", Standing::Enrolled, false),
        conv: Conversation::new(1 << 20, 4096),
        now: 0,
    };
    assert_eq!(run.book.summary().counts, None);
    assert!(matches!(run.op(), Op::Collect { after: None }));
    run.answer(Err(Failure::Unreachable { maybe_sent: false }));
    let summary = run.book.summary();
    assert_eq!(
        (summary.state, summary.counts),
        (HeaderState::Unreachable, None)
    );
    assert!(matches!(run.op(), Op::ListAll));
    run.answer(Ok(Answer::Tasks(vec![view(1, 1, TaskState::Held)])));
    assert_eq!(
        run.book.summary().counts,
        Some(Counts { tasks: 1, held: 1 })
    );
    run.book.stop(&mut run.conv);
    let summary = run.book.summary();
    assert_eq!(
        (summary.state, summary.counts),
        (HeaderState::LoginEnded, None)
    );
}

#[test]
fn the_summary_reports_what_waits_for_room() {
    let mut run = full_run();
    let waiting = |run: &Run| {
        let summary = run.book.summary();
        (summary.reports_waiting, summary.notice_waiting)
    };
    assert_eq!(waiting(&run), (0, false));
    run.enter(&format!("/add 1 {}", "m".repeat(100)));
    assert_eq!(waiting(&run), (0, true));
    run.now = COLLECT_IDLE_MS;
    assert!(matches!(run.op(), Op::Collect { after: None }));
    run.answer(reports(vec![
        report(1, 2, &"b".repeat(100), None),
        report(1, 3, &"c".repeat(100), None),
    ]));
    assert_eq!(waiting(&run), (2, true));
}
