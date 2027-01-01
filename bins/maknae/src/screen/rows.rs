use super::wrap::{cell_width, RowSpan, Wrapper};
use crate::screen::escape::{display_piece, DISPLAY_PIECE_MAX};
use crate::tasking::text::Words;
use maknae_client::{Body, Conversation, EntryId, Escaper, Flow};
use std::collections::VecDeque;
use std::ops::Range;
use zeroize::Zeroizing;

pub(crate) const EARLIER_OUTPUT_DROPPED: &str = "earlier output dropped";
const CHECKPOINT_ROWS: u32 = 64;
const TAB_STOP: usize = 8;
const TAB_SPACES: &str = "        ";

/// A place in an entry's shown text: `shown` is its offset there, `source` the
/// offset in the entry's line and then its stored text of the character whose
/// piece holds it, `col` the tab column before that character, and `skip` the
/// bytes of its piece before it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Mark {
    shown: usize,
    source: usize,
    col: usize,
    skip: u8,
}

impl Mark {
    fn within(self, bytes: usize) -> Mark {
        Mark {
            shown: self.shown + bytes,
            skip: self.skip + bytes as u8,
            ..self
        }
    }
}

/// Hands on an entry's shown text from a mark: each stored character as its
/// display piece, a tab as the spaces to the next stop counted from the start
/// of its line.
struct Shown<'f> {
    at: Mark,
    each: &'f mut dyn FnMut(Mark, &str) -> Flow,
}

impl Escaper for Shown<'_> {
    fn raw(&mut self, text: &str) -> Flow {
        let mut buf = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
        for c in text.chars() {
            let at = self.at;
            let (piece, col) = match c {
                '\t' => {
                    let n = TAB_STOP - at.col % TAB_STOP;
                    (&TAB_SPACES[..n], at.col + n)
                }
                '\n' => ("\n", 0),
                _ => (display_piece(c, &mut buf), at.col + cell_width(c)),
            };
            let rest = piece.get(usize::from(at.skip)..).unwrap_or_default();
            self.at = Mark {
                shown: at.shown + rest.len(),
                source: at.source + c.len_utf8(),
                col,
                skip: 0,
            };
            if (self.each)(at, rest) == Flow::Stop {
                return Flow::Stop;
            }
        }
        Flow::More
    }
}

/// Hands `to` what entry `id` shows from `from`: the line `words` write for
/// it, then its stored text.
fn read_from(store: &Conversation, words: &Words, id: EntryId, from: usize, to: &mut Shown<'_>) {
    let Some(body) = store.body(id) else {
        return;
    };
    let (mut line_len, mut flow) = (0, Flow::More);
    words.line(store.who(id), &body, &mut |piece| {
        let start = line_len;
        line_len += piece.len();
        if flow == Flow::More && line_len > from {
            if let Some(piece) = piece.get(from.saturating_sub(start)..) {
                flow = to.raw(piece);
            }
        }
    });
    if flow == Flow::More {
        store.read(id, from.saturating_sub(line_len), to);
    }
}

/// Hands `each` the characters entry `id` shows from `from`; the mark where they end.
fn chars_from(
    store: &Conversation,
    words: &Words,
    id: EntryId,
    from: Mark,
    each: &mut dyn FnMut(Mark, char) -> Flow,
) -> Mark {
    each_char(from, each, |to| {
        read_from(store, words, id, from.source, to)
    })
}

/// The characters of `text`'s shown text from `from`, as an entry's are read.
fn text_chars(text: &str, from: Mark, each: &mut dyn FnMut(Mark, char) -> Flow) -> Mark {
    each_char(from, each, |to| {
        to.raw(text.get(from.source..).unwrap_or_default());
    })
}

fn each_char(
    from: Mark,
    each: &mut dyn FnMut(Mark, char) -> Flow,
    read: impl FnOnce(&mut Shown<'_>),
) -> Mark {
    let mut pieces = |at: Mark, piece: &str| {
        for (i, c) in piece.char_indices() {
            if each(at.within(i), c) == Flow::Stop {
                return Flow::Stop;
            }
        }
        Flow::More
    };
    let mut shown = Shown {
        at: from,
        each: &mut pieces,
    };
    read(&mut shown);
    shown.at
}

/// Hands `each` the rows, from row `row` on, of the shown text `chars` reads
/// from `from`, wrapped at `width`, until it says stop. With `room`, a last row
/// with no room for one more column is followed by an empty row.
fn wrap_rows(
    width: u16,
    from: Mark,
    mut row: u32,
    room: bool,
    chars: impl FnOnce(Mark, &mut dyn FnMut(Mark, char) -> Flow) -> Mark,
    each: &mut dyn FnMut(u32, Row) -> Flow,
) {
    let mut wrapper = Wrapper::new(width, from.shown);
    let mut start = Some(from);
    let mut flow = Flow::More;
    let end = chars(from, &mut |at, c| {
        start.get_or_insert(at);
        for closed in wrapper.feed(at, at.shown, c) {
            flow = each(
                row,
                Row {
                    span: closed.span,
                    from: start.unwrap_or(at),
                },
            );
            if flow == Flow::Stop {
                return flow;
            }
            row += 1;
            start = closed.next;
        }
        Flow::More
    });
    if flow == Flow::Stop {
        return;
    }
    let (dropped, last) = wrapper.finish(end.shown);
    let after = (room && !wrapper.room()).then_some(RowSpan {
        start: end.shown,
        end: end.shown,
    });
    for span in dropped.into_iter().chain([last]).chain(after) {
        if each(
            row,
            Row {
                span,
                from: start.unwrap_or(end),
            },
        ) == Flow::Stop
        {
            return;
        }
        row += 1;
        start = None;
    }
}

/// Rows `rows` of what `chars` reads from a checkpoint `from` at row `row`, into the empty `out`.
fn rows_in(
    width: u16,
    from: Mark,
    row: u32,
    rows: Range<u32>,
    chars: impl FnOnce(Mark, &mut dyn FnMut(Mark, char) -> Flow) -> Mark,
    out: &mut Vec<Row>,
) {
    wrap_rows(width, from, row, false, chars, &mut |k, r| {
        if rows.contains(&k) {
            out.push(r);
        }
        if out.len() == rows.len() {
            Flow::Stop
        } else {
            Flow::More
        }
    });
}

/// The rows `text` shows at `width`, made as an entry's are, into `out` (cleared
/// first); when the last has no room for one more column, an empty row after it.
pub(crate) fn text_rows(text: &str, width: u16, out: &mut Vec<Row>) {
    out.clear();
    wrap_rows(
        width,
        Mark::default(),
        0,
        true,
        |from, each| text_chars(text, from, each),
        &mut |_, row| {
            out.push(row);
            Flow::More
        },
    );
}

/// Hands each character `row` of `text` shows to `put`, with the offset in
/// `text` of the character it is shown for, until `put` says stop.
pub(crate) fn draw_text(text: &str, row: &Row, put: &mut dyn FnMut(usize, char) -> Flow) {
    let end = row.span.end;
    text_chars(text, row.from, &mut |at, c| {
        if at.shown >= end {
            return Flow::Stop;
        }
        put(at.source, c)
    });
}

/// Hands on the text entry `id` shows, in pieces, until `to` says stop.
pub(crate) fn shown(
    store: &Conversation,
    words: &Words,
    id: EntryId,
    to: &mut dyn FnMut(&str) -> Flow,
) {
    let mut each = |_, piece: &str| to(piece);
    let mut to = Shown {
        at: Mark::default(),
        each: &mut each,
    };
    read_from(store, words, id, 0, &mut to);
}

/// One row of an entry: its span in the entry's shown text, and where it starts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Row {
    pub span: RowSpan,
    from: Mark,
}

impl Row {
    /// The offset in the source text of the character the row starts in.
    pub(crate) fn source(&self) -> usize {
        self.from.source
    }

    /// Whether the row starts inside the piece of that character.
    pub(crate) fn mid_piece(&self) -> bool {
        self.from.skip > 0
    }
}

/// Maknae's rows before an item: a blank row, then a head row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Lead {
    pub blank: bool,
    pub head: bool,
}

impl Lead {
    pub(crate) fn rows(self) -> u32 {
        u32::from(self.blank) + u32::from(self.head)
    }
}

/// An entry that stands a blank row apart from the items beside it.
fn apart(body: Option<&Body>) -> bool {
    match body {
        Some(Body::Request { .. } | Body::Report { .. } | Body::Closed { .. }) => true,
        Some(Body::Notice(_) | Body::Note) | None => false,
    }
}

struct WrapIndex {
    width: u16,
    rows: u32,
    checkpoints: Vec<Mark>,
}

struct Record {
    id: EntryId,
    /// The rows drawn so far at `Page::drawn_width`, while not yet seen.
    drawn: Option<Range<u32>>,
    index: Option<WrapIndex>,
}

/// The conversation as rows: the store, each entry's wrap at the width last
/// asked, and the rows drawn of each entry not yet seen.
pub(crate) struct Page {
    pub store: Conversation,
    words: Words,
    records: VecDeque<Record>,
    drawn_width: u16,
}

impl Page {
    pub(crate) fn new(store: Conversation, words: Words) -> Page {
        Page {
            store,
            words,
            records: VecDeque::new(),
            drawn_width: 0,
        }
    }

    /// Takes the agents' names past those it has; a name never changes, so
    /// no wrap is made stale.
    pub(crate) fn learn(&mut self, names: &[String]) {
        self.words.learn(names);
    }

    /// Whom request `id` is for, as its head row names them.
    pub(crate) fn to(&self, id: EntryId) -> Option<(&str, Option<u32>)> {
        let body = self.store.body(id)?;
        self.words.to(self.store.who(id), &body)
    }

    /// Forgets the records of entries the store dropped and adds one for each new entry.
    fn sync(&mut self) {
        match self.store.first() {
            Some(first) => {
                while self.records.front().is_some_and(|r| r.id < first) {
                    self.records.pop_front();
                }
            }
            None => self.records.clear(),
        }
        let mut next = match self.records.back() {
            Some(last) => self.store.next(last.id),
            None => self.store.first(),
        };
        while let Some(id) = next {
            self.records.push_back(Record {
                id,
                drawn: None,
                index: None,
            });
            next = self.store.next(id);
        }
    }

    fn record_at(&mut self, id: EntryId) -> Option<usize> {
        self.sync();
        let first = self.records.front()?.id.get();
        let at = usize::try_from(id.get().checked_sub(first)?).ok()?;
        (at < self.records.len()).then_some(at)
    }

    /// The first row source: the dropped notice once output was dropped, else the oldest entry.
    pub(crate) fn first_item(&self) -> Option<EntryId> {
        if self.store.dropped_earlier() {
            Some(EntryId::DROPPED_NOTICE)
        } else {
            self.store.first()
        }
    }

    pub(crate) fn last_item(&self) -> Option<EntryId> {
        self.store.last().or_else(|| self.first_item())
    }

    pub(crate) fn next_item(&self, id: EntryId) -> Option<EntryId> {
        if id == EntryId::DROPPED_NOTICE {
            return self.store.first();
        }
        self.store.next(id)
    }

    pub(crate) fn prev_item(&self, id: EntryId) -> Option<EntryId> {
        if id == EntryId::DROPPED_NOTICE {
            return None;
        }
        match self.store.prev(id) {
            Some(prev) => Some(prev),
            None if self.store.dropped_earlier() => Some(EntryId::DROPPED_NOTICE),
            None => None,
        }
    }

    /// Whether `id` is still a row source.
    pub(crate) fn has_item(&self, id: EntryId) -> bool {
        if id == EntryId::DROPPED_NOTICE {
            self.store.dropped_earlier()
        } else {
            self.store.has(id)
        }
    }

    /// The rows of Maknae's own shown before `id`.
    pub(crate) fn lead(&self, id: EntryId) -> Lead {
        let body = self.store.body(id);
        let head = matches!(body, Some(Body::Request { .. }));
        let blank = self
            .prev_item(id)
            .is_some_and(|prev| apart(body.as_ref()) || apart(self.store.body(prev).as_ref()));
        Lead { blank, head }
    }

    /// Entries after `id` not yet seen.
    pub(crate) fn unseen_after(&self, id: EntryId) -> u32 {
        self.store.unseen_after(id)
    }

    /// Rows `id` takes at `width`; the dropped notice is one row.
    pub(crate) fn item_rows(&mut self, id: EntryId, width: u16) -> u32 {
        if id == EntryId::DROPPED_NOTICE {
            return 1;
        }
        self.index(id, width).map_or(0, |i| i.rows)
    }

    /// Rows `rows` of `id` at `width`, into `out` (cleared first).
    pub(crate) fn rows_of(
        &mut self,
        id: EntryId,
        width: u16,
        rows: Range<u32>,
        out: &mut Vec<Row>,
    ) {
        out.clear();
        if id == EntryId::DROPPED_NOTICE {
            if rows.contains(&0) {
                out.push(Row {
                    span: RowSpan {
                        start: 0,
                        end: EARLIER_OUTPUT_DROPPED.len(),
                    },
                    from: Mark::default(),
                });
            }
            return;
        }
        let checkpoint = (rows.start / CHECKPOINT_ROWS) as usize;
        let Some(&from) = self
            .index(id, width)
            .and_then(|i| i.checkpoints.get(checkpoint))
        else {
            return;
        };
        let (store, words) = (&self.store, &self.words);
        rows_in(
            width,
            from,
            checkpoint as u32 * CHECKPOINT_ROWS,
            rows,
            |from, each| chars_from(store, words, id, from, each),
            out,
        );
    }

    /// Hands the characters of `row` of `id` to `put`, until it says stop.
    pub(crate) fn draw(&self, id: EntryId, row: &Row, put: &mut dyn FnMut(char) -> Flow) {
        if id == EntryId::DROPPED_NOTICE {
            let text = EARLIER_OUTPUT_DROPPED
                .get(row.span.start..row.span.end)
                .unwrap_or_default();
            for c in text.chars() {
                if put(c) == Flow::Stop {
                    return;
                }
            }
            return;
        }
        let end = row.span.end;
        chars_from(&self.store, &self.words, id, row.from, &mut |at, c| {
            if at.shown >= end {
                return Flow::Stop;
            }
            put(c)
        });
    }

    /// Forgets the rows drawn of every entry not yet seen when `width` is not the
    /// width they were drawn at.
    pub(crate) fn drawn_at(&mut self, width: u16) {
        if width != self.drawn_width {
            self.drawn_width = width;
            for record in &mut self.records {
                record.drawn = None;
            }
        }
    }

    /// Rows `rows` of `id` were drawn at `width`. The entry is seen once the rows
    /// drawn, joined while each new run overlaps or touches them and replaced by
    /// one that does not, cover all of it.
    pub(crate) fn mark_rows(&mut self, id: EntryId, width: u16, rows: Range<u32>) {
        self.drawn_at(width);
        if rows.is_empty() || self.store.is_seen(id) != Some(false) {
            return;
        }
        let total = self.item_rows(id, width);
        let Some(at) = self.record_at(id) else {
            return;
        };
        let record = &mut self.records[at];
        let drawn = match record.drawn.take() {
            Some(d) if rows.start <= d.end && d.start <= rows.end => {
                d.start.min(rows.start)..d.end.max(rows.end)
            }
            Some(_) | None => rows,
        };
        if drawn.start == 0 && drawn.end >= total {
            self.store.seen(id, id);
        } else {
            record.drawn = Some(drawn);
        }
    }

    fn index(&mut self, id: EntryId, width: u16) -> Option<&WrapIndex> {
        let at = self.record_at(id)?;
        let fresh = self.records[at]
            .index
            .as_ref()
            .is_some_and(|i| i.width == width);
        if !fresh {
            let (store, words) = (&self.store, &self.words);
            let mut rows = 0u32;
            let mut checkpoints = Vec::new();
            wrap_rows(
                width,
                Mark::default(),
                0,
                false,
                |from, each| chars_from(store, words, id, from, each),
                &mut |k, row| {
                    if k.is_multiple_of(CHECKPOINT_ROWS) {
                        checkpoints.push(row.from);
                    }
                    rows = k + 1;
                    Flow::More
                },
            );
            self.records[at].index = Some(WrapIndex {
                width,
                rows,
                checkpoints,
            });
        }
        self.records[at].index.as_ref()
    }
}

/// Pushes a request for `text`, entered through a session of its own.
#[cfg(test)]
pub(crate) fn push_request(store: &mut Conversation, text: &str) -> EntryId {
    use crate::tasking::session::Session;
    use maknae_client::Standing;
    let mut session = Session::new("hobi", Standing::Enrolled, false);
    session.enter(Zeroizing::new(text.into()), 0, store);
    let id = store.last().unwrap();
    assert!(matches!(store.body(id), Some(Body::Request { .. })));
    id
}

/// Pushes a report of `text` on task #1, collected by a session of its own as it opens.
#[cfg(test)]
pub(crate) fn push_report(store: &mut Conversation, text: &str) -> EntryId {
    use crate::tasking::session::Session;
    use maknae_client::{Answer, Op, Standing};
    use maknae_proto::{SecretText, TaskCursor, TaskId, TaskRef, TaskReportPage, TaskReportView};
    let mut session = Session::new("hobi", Standing::Enrolled, false);
    assert!(matches!(
        session.next_op(0, store),
        Some(Op::Collect {
            after: None,
            task: None
        })
    ));
    let report = TaskReportView {
        task: TaskRef::from_id(&TaskId([1; 16])),
        agent: "hobi".into(),
        close: None,
        text: SecretText::from(Zeroizing::new(text.into())),
        at_secs: 0,
        cursor: TaskCursor::from_seq(1),
    };
    let page = TaskReportPage {
        entries: vec![report],
        next: None,
    };
    session.done(Ok(Answer::Reports(page)), 0, store);
    let id = store.last().unwrap();
    assert!(matches!(store.body(id), Some(Body::Report { .. })));
    id
}

/// What [`push_desk`] put in the conversation.
#[cfg(test)]
pub(crate) struct Desked {
    /// `@<second> …`, then `/add 1 …` to the task it made.
    pub request: EntryId,
    pub add: EntryId,
    /// One report of each agent, read by `/inbox`, in list order.
    pub reports: Vec<EntryId>,
    pub names: Vec<String>,
}

/// Through a session over the agents `names`, addressed to the first: a task
/// for the second and an add to it, then `/inbox` with a report of each.
#[cfg(test)]
pub(crate) fn push_desk(store: &mut Conversation, names: [&str; 2]) -> Desked {
    use maknae_client::{Answer, Call, Desk, Failure, Op};
    use maknae_proto::{
        AgentEntry, AgentStanding, SecretText, TaskCursor, TaskId, TaskPage, TaskRef,
        TaskReportPage, TaskReportView, TaskState, TaskView,
    };
    let entries: Vec<AgentEntry> = names
        .iter()
        .map(|name| AgentEntry {
            agent: (*name).into(),
            standing: AgentStanding::Enrolled,
            waiting: 1,
            board: false,
        })
        .collect();
    let view = |n: u8, agent: &str| TaskView {
        task: TaskRef::from_id(&TaskId([n; 16])),
        agent: agent.into(),
        state: TaskState::Queued,
        close: None,
        submitted_secs: 0,
        elapsed_secs: 0,
        actions: 0,
        last_action_secs: None,
        cursor: TaskCursor::from_seq(u64::from(n)),
        bindings: vec![],
        reach: vec![],
    };
    let mut desk = Desk::new(&entries, 0, Some(names[0]));
    let mut open: Vec<Vec<TaskView>> = vec![Vec::new(), Vec::new()];
    let mut inboxed = [false; 2];
    let mut pump = |desk: &mut Desk, store: &mut Conversation| {
        for _ in 0..64 {
            let Some(call) = desk.next_op(0, store) else {
                return;
            };
            let answer: Result<Answer, Failure> = match call {
                Call::Agents => Ok(Answer::Agents {
                    entries: entries.clone(),
                    undecided: 0,
                }),
                Call::Agent(who, op) => {
                    let at = usize::from(who.0);
                    let agent = names[at];
                    match op {
                        Op::ListAll => Ok(Answer::Tasks(open[at].clone())),
                        Op::Poll { .. } => Ok(Answer::Page(TaskPage {
                            entries: open[at].clone(),
                            next: None,
                        })),
                        Op::Submit { .. } => {
                            let task = view(10 + who.0 as u8, agent);
                            open[at].push(task.clone());
                            Ok(Answer::Submitted(task, vec![]))
                        }
                        Op::Add { .. } => Ok(Answer::Added(open[at][0].clone(), vec![])),
                        Op::Collect {
                            after: None,
                            task: None,
                        } => {
                            let first = !std::mem::replace(&mut inboxed[at], true);
                            let entries = first
                                .then(|| TaskReportView {
                                    task: TaskRef::from_id(&TaskId([20 + who.0 as u8; 16])),
                                    agent: agent.into(),
                                    close: None,
                                    text: SecretText::from(Zeroizing::new(format!(
                                        "the report of {agent}"
                                    ))),
                                    at_secs: 0,
                                    cursor: TaskCursor::from_seq(30 + u64::from(who.0)),
                                })
                                .into_iter()
                                .collect();
                            Ok(Answer::Reports(TaskReportPage {
                                entries,
                                next: None,
                            }))
                        }
                        Op::Collect { .. } => Ok(Answer::Reports(TaskReportPage {
                            entries: vec![],
                            next: None,
                        })),
                        other => panic!("{other:?}"),
                    }
                }
                Call::StopAll => panic!("stop all"),
            };
            desk.done(answer, 0, store);
        }
        panic!("the session never settled");
    };
    pump(&mut desk, store);
    let mut entered = |line: &str, desk: &mut Desk, store: &mut Conversation| {
        desk.enter(Zeroizing::new(line.into()), 0, store);
        let id = store.last().unwrap();
        pump(desk, store);
        id
    };
    let request = entered(
        &format!("@{} compare the configs", names[1]),
        &mut desk,
        store,
    );
    let add = entered("/add 1 and the staging one", &mut desk, store);
    entered("/inbox", &mut desk, store);
    let reports = std::iter::successors(store.first(), |id| store.next(*id))
        .filter(|id| matches!(store.body(*id), Some(Body::Report { .. })))
        .collect();
    assert!(matches!(
        store.body(add),
        Some(Body::Request { add_to: Some(1) })
    ));
    Desked {
        request,
        add,
        reports,
        names: desk.names().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::escape::{display_safe_len, DISPLAY_EXPANSION};
    use crate::screen::tui::place::placed_whole;
    use crate::screen::wrap::{random_text, rows_for};
    use maknae_client::BLOCK_BYTES;

    fn words() -> Words {
        Words::new("hobi")
    }

    fn shown_text(c: &Conversation, id: EntryId) -> String {
        let mut text = String::new();
        shown(c, &words(), id, &mut |piece| {
            text.push_str(piece);
            Flow::More
        });
        text
    }

    fn drawn(page: &Page, id: EntryId, row: &Row) -> String {
        let mut text = String::new();
        page.draw(id, row, &mut |c| {
            text.push(c);
            Flow::More
        });
        text
    }

    fn rows(page: &mut Page, id: EntryId, width: u16, rows: Range<u32>) -> Vec<String> {
        let mut out = Vec::new();
        page.rows_of(id, width, rows, &mut out);
        out.iter().map(|r| drawn(page, id, r)).collect()
    }

    fn pieces_read(c: &Conversation, id: EntryId) -> usize {
        struct Count(usize);
        impl Escaper for Count {
            fn raw(&mut self, _: &str) -> Flow {
                self.0 += 1;
                Flow::More
            }
        }
        let mut count = Count(0);
        c.read(id, 0, &mut count);
        count.0
    }

    #[test]
    fn one_maximal_hostile_report_fits_the_cap() {
        let ceiling = maknae_config::PROMPT_MAX_CEILING;
        let mut c = Conversation::for_prompt_ceiling(ceiling);
        let hostile = "\u{1b}".repeat(ceiling);
        assert_eq!(display_safe_len(&hostile), DISPLAY_EXPANSION * ceiling);
        let report = c.push_note(&hostile).unwrap();
        drop(hostile);
        let (mut len, mut escapes) = (0, true);
        shown(&c, &words(), report, &mut |piece| {
            len += piece.len();
            escapes &= piece == "\\u{001b}";
            Flow::More
        });
        assert_eq!(len, DISPLAY_EXPANSION * ceiling);
        assert!(escapes);
    }

    #[test]
    fn small_entries_share_a_block_and_a_large_one_spans_blocks_without_splitting_a_piece() {
        let mut c = Conversation::new(64 * 8, 64);
        let l = c.push_note(&"가나다\u{1b}".repeat(10)).unwrap();
        assert_eq!(shown_text(&c, l), "가나다\\u{001b}".repeat(10));
    }

    #[test]
    fn a_request_has_a_head_row_and_entries_but_not_notes_stand_a_blank_row_apart() {
        let lead = |blank, head| Lead { blank, head };
        let mut page = Page::new(Conversation::new(64 * 4, 64), words());
        let request = push_request(&mut page.store, "first");
        let report = push_report(&mut page.store, "done");
        let after_report = page.store.push_note("one").unwrap();
        let after_note = page.store.push_note("two").unwrap();
        let after_note_request = push_request(&mut page.store, "again");
        for (id, want) in [
            (request, lead(false, true)),
            (report, lead(true, false)),
            (after_report, lead(true, false)),
            (after_note, lead(false, false)),
            (after_note_request, lead(true, true)),
        ] {
            assert_eq!(page.lead(id), want, "{id:?}");
        }
        assert_eq!(lead(true, true).rows(), 2);
        assert_eq!(lead(true, false).rows(), 1);
        assert_eq!(lead(false, true).rows(), 1);
        assert_eq!(lead(false, false).rows(), 0);

        for (request, want) in [(false, lead(false, false)), (true, lead(true, true))] {
            let mut page = Page::new(Conversation::new(64, 64), words());
            let gone = push_request(&mut page.store, &"a".repeat(64));
            let after = if request {
                push_request(&mut page.store, &"b".repeat(64))
            } else {
                page.store.push_note(&"b".repeat(64)).unwrap()
            };
            assert!(!page.has_item(gone), "{request}");
            assert_eq!(page.prev_item(after), Some(EntryId::DROPPED_NOTICE));
            assert_eq!(page.lead(EntryId::DROPPED_NOTICE), lead(false, false));
            assert_eq!(page.lead(after), want, "{request}");
        }
    }

    #[test]
    fn a_report_head_names_the_entrys_own_agent() {
        let mut page = Page::new(Conversation::new(1 << 20, 4096), Words::desk(&[]));
        let desked = push_desk(&mut page.store, ["hobi", "jin\u{1b}"]);
        page.learn(&desked.names);
        let heads: Vec<String> = desked
            .reports
            .iter()
            .map(|id| {
                let mut text = String::new();
                shown(&page.store, &page.words, *id, &mut |piece| {
                    text.push_str(piece);
                    Flow::More
                });
                text.lines().next().unwrap().to_string()
            })
            .collect();
        assert_eq!(
            heads,
            [
                "hobi #2 · while you were away",
                "jin\\u{001b} #3 · while you were away"
            ]
        );
        assert_eq!(page.to(desked.request), Some(("jin\\u{001b}", None)));
        assert_eq!(page.to(desked.add), Some(("jin\\u{001b}", Some(1))));
        assert_eq!(page.to(desked.reports[0]), None);
    }

    #[test]
    fn an_entry_read_through_after_a_glimpse_of_its_end_is_seen() {
        let mut page = Page::new(Conversation::new(64 * 4, 64), words());
        let text: Vec<String> = (0..10).map(|i| format!("r{i}")).collect();
        let id = page.store.push_note(&text.join("\n")).unwrap();
        page.mark_rows(id, 10, 7..10);
        for rows in [0..3, 3..6] {
            page.mark_rows(id, 10, rows);
        }
        assert_eq!(page.store.is_seen(id), Some(false));
        page.mark_rows(id, 10, 6..9);
        assert_eq!(page.store.is_seen(id), Some(false));
        page.mark_rows(id, 10, 7..10);
        assert_eq!(page.store.is_seen(id), Some(true));
    }

    #[test]
    fn rows_drawn_with_an_empty_run_still_join() {
        let mut page = Page::new(Conversation::new(64 * 4, 64), words());
        let id = page.store.push_note("ab\ncd").unwrap();
        page.mark_rows(id, 10, 0..0);
        page.mark_rows(id, 10, 1..2);
        assert_eq!(page.store.is_seen(id), Some(false));
        page.mark_rows(id, 10, 0..1);
        assert_eq!(page.store.is_seen(id), Some(true));
    }

    #[test]
    fn a_tab_expands_to_the_next_eight_column_stop() {
        let mut c = Conversation::new(64 * 8, 64);
        let cases = [
            ("a\tb", format!("a{}b", " ".repeat(7))),
            ("12345678\tx", format!("12345678{}x", " ".repeat(8))),
            (
                "a\tb\n\tc",
                format!("a{}b\n{}c", " ".repeat(7), " ".repeat(8)),
            ),
            ("가\tx", format!("가{}x", " ".repeat(6))),
            ("\u{1b}\tx", format!("\\u{{001b}}{}x", " ".repeat(8))),
            ("\t\t", " ".repeat(16)),
            ("ab\t\tx", format!("ab{}x", " ".repeat(14))),
        ];
        for (input, want) in cases {
            let id = c.push_note(input).unwrap();
            assert_eq!(shown_text(&c, id), want, "{input:?}");
            assert!(!shown_text(&c, id).contains('\t'));
        }
    }

    #[test]
    fn an_entry_spanning_blocks_wraps_as_one_text() {
        let mut page = Page::new(Conversation::new(64 * 8, 64), words());
        let long = "abcdefghij".repeat(20);
        let id = page.store.push_note(&long).unwrap();
        assert!(pieces_read(&page.store, id) > 2);
        assert_eq!(page.item_rows(id, 30), 7);
        assert_eq!(
            rows(&mut page, id, 30, 2..4),
            [long[60..90].to_string(), long[90..120].to_string()]
        );
        assert_eq!(page.item_rows(id, 200), 1);
        assert_eq!(page.item_rows(EntryId::DROPPED_NOTICE, 10), 1);
    }

    #[test]
    fn row_lookups_past_a_checkpoint_match_a_full_wrap() {
        let mut page = Page::new(Conversation::new(BLOCK_BYTES * 4, BLOCK_BYTES), words());
        let long: String = (0..2000).map(|i| format!("line {i}\n")).collect();
        let id = page.store.push_note(&long).unwrap();
        assert_eq!(page.item_rows(id, 40), 2001);
        assert_eq!(
            rows(&mut page, id, 40, 700..703),
            ["line 700", "line 701", "line 702"]
        );
        assert_eq!(rows(&mut page, id, 40, 1999..2005), ["line 1999", ""]);
    }

    #[test]
    fn a_row_that_starts_inside_an_escape_or_a_tab_resumes_there() {
        let escapes = "\u{1b}a".repeat(CHECKPOINT_ROWS as usize * 3 / 2);
        let tabs = vec!["abc\tde\t"; CHECKPOINT_ROWS as usize].join("\n");
        for (text, width) in [(escapes, 5), (tabs, 6)] {
            let mut page = Page::new(Conversation::new(1 << 20, 4096), words());
            let id = page.store.push_note(&text).unwrap();
            let full = shown_text(&page.store, id);
            let mut want = Vec::new();
            rows_for(&full, width, &mut want);
            let total = page.item_rows(id, width);
            assert_eq!(total as usize, want.len());
            assert!(total > 2 * CHECKPOINT_ROWS, "{total}");
            let mut out = Vec::new();
            for r in 0..total {
                page.rows_of(id, width, r..r + 1, &mut out);
                let span = want[r as usize];
                assert_eq!(out.len(), 1, "row {r}");
                assert_eq!(out[0].span, span, "row {r}");
                assert_eq!(
                    drawn(&page, id, &out[0]),
                    full[span.start..span.end],
                    "row {r}"
                );
            }
            let index = page.records[0].index.as_ref().unwrap();
            assert_eq!(index.checkpoints.len(), 3);
            assert!(index.checkpoints[1..].iter().all(|m| m.skip > 0));
        }
    }

    #[test]
    fn a_lookup_past_a_checkpoint_inside_marked_text_matches_a_full_wrap() {
        let mut page = Page::new(Conversation::new(1 << 20, 4096), words());
        let id = page
            .store
            .push_note(&"e\u{301}\u{302}\u{303}".repeat(7 * 650))
            .unwrap();
        let full = shown_text(&page.store, id);
        let width = 10;
        let mut want = Vec::new();
        rows_for(&full, width, &mut want);
        assert!(want.len() > 600, "{}", want.len());
        assert_eq!(page.item_rows(id, width) as usize, want.len());
        let mut out = Vec::new();
        let last = (want.len() as u32 - 2) / CHECKPOINT_ROWS;
        assert!(last >= 2, "{last}");
        let edges = (1..=last).flat_map(|k| {
            let at = k * CHECKPOINT_ROWS;
            [at - 1..at + 1, at..at + 2, at + 1..at + 2]
        });
        for range in [250..270, 500..520].into_iter().chain(edges) {
            page.rows_of(id, width, range.clone(), &mut out);
            assert_eq!(out.len(), range.len(), "{range:?}");
            let spans: Vec<RowSpan> = out.iter().map(|r| r.span).collect();
            assert_eq!(spans, want[range.start as usize..range.end as usize]);
            for row in &out {
                let text = &full[row.span.start..row.span.end];
                assert!(text.starts_with('e'), "{text:?}");
                assert_eq!(drawn(&page, id, row), text);
            }
        }
    }

    #[test]
    fn a_base_under_five_thousand_marks_wraps_into_rows_that_all_place_whole() {
        let heavy = format!("a{}", "\u{301}".repeat(30)).repeat(60);
        let zalgo = format!("xyz a{}", "\u{301}".repeat(5000));
        for (text, width) in [
            (zalgo.as_str(), 40),
            (zalgo.as_str(), 12),
            (heavy.as_str(), 20),
        ] {
            let mut page = Page::new(Conversation::new(1 << 20, 4096), words());
            let id = page.store.push_note(text).unwrap();
            let full = shown_text(&page.store, id);
            let total = page.item_rows(id, width);
            assert!(total > 1, "{total}");
            let mut out = Vec::new();
            page.rows_of(id, width, 0..total, &mut out);
            assert_eq!(out.len(), total as usize);
            assert_eq!(out[0].span.start, 0);
            assert_eq!(out[out.len() - 1].span.end, full.len());
            for pair in out.windows(2) {
                assert_eq!(pair[0].span.end, pair[1].span.start);
            }
            for row in &out {
                let drawn = drawn(&page, id, row);
                assert_eq!(drawn, full[row.span.start..row.span.end]);
                assert!(placed_whole(&drawn, width), "{width} {drawn:?}");
            }
        }
    }

    #[test]
    fn rows_found_through_a_checkpoint_are_the_rows_of_a_full_wrap() {
        let mut seed = 0x2545_f491_4f6c_dd1d;
        for case in 0..4 {
            let text = random_text(&mut seed, 4000 + 500 * case);
            let mut page = Page::new(Conversation::new(1 << 20, 4096), words());
            let id = page.store.push_note(&text).unwrap();
            let full = shown_text(&page.store, id);
            let mut out = Vec::new();
            for width in (1..=40).chain([110, 1020]) {
                let mut want = Vec::new();
                rows_for(&full, width, &mut want);
                let total = page.item_rows(id, width);
                assert_eq!(total as usize, want.len(), "{width}");
                assert!(total > 2 * CHECKPOINT_ROWS, "{width} {total}");
                let edges = (1..=total / CHECKPOINT_ROWS).map(|k| {
                    let at = k * CHECKPOINT_ROWS;
                    at - 1..(at + 1).min(total)
                });
                let windows = (0..total.div_ceil(CHECKPOINT_ROWS)).map(|k| {
                    let at = k * CHECKPOINT_ROWS;
                    at..(at + CHECKPOINT_ROWS).min(total)
                });
                for range in windows.chain(edges) {
                    page.rows_of(id, width, range.clone(), &mut out);
                    let spans: Vec<RowSpan> = out.iter().map(|r| r.span).collect();
                    assert_eq!(
                        spans,
                        want[range.start as usize..range.end as usize],
                        "{width} {range:?}"
                    );
                    for row in &out {
                        let span = row.span;
                        assert_eq!(drawn(&page, id, row), full[span.start..span.end]);
                    }
                }
            }
        }
    }

    #[test]
    fn a_tab_counts_from_its_line_start_also_after_a_word_breaks() {
        let mut page = Page::new(Conversation::new(1 << 16, 4096), words());
        let id = page
            .store
            .push_note("a\tbbbbbbbbbbbb\tc\nxyz abcdefg\tw")
            .unwrap();
        assert_eq!(
            rows(&mut page, id, 10, 0..6),
            [
                "a       ",
                "bbbbbbbbbb",
                "bb    c",
                "xyz ",
                "abcdefg   ",
                " w"
            ]
        );
    }

    #[test]
    fn every_character_of_a_text_is_on_its_rows_but_line_breaks_and_dropped_spaces() {
        let mut seed = 0x9e37_79b9_7f4a_7c15;
        let mut out = Vec::new();
        for case in 0..300 {
            let text = random_text(&mut seed, 1 + case % 120);
            let full = {
                let mut full = String::new();
                text_chars(&text, Mark::default(), &mut |_, c| {
                    full.push(c);
                    Flow::More
                });
                full
            };
            for width in [1, 2, 7, 34, 74] {
                text_rows(&text, width, &mut out);
                let mut want = Vec::new();
                rows_for(&full, width, &mut want);
                let spans: Vec<RowSpan> = out.iter().map(|r| r.span).collect();
                assert_eq!(spans[..want.len()], want, "{width} {text:?}");
                let last = want[want.len() - 1];
                let full_row = !placed_whole(&format!("{} ", &full[last.start..last.end]), width);
                assert_eq!(
                    spans.len() - want.len(),
                    usize::from(full_row),
                    "{width} {text:?}"
                );
                if full_row {
                    let end = RowSpan {
                        start: full.len(),
                        end: full.len(),
                    };
                    assert_eq!(spans[want.len()], end);
                    assert_eq!(out[want.len()].source(), text.len());
                }
                for row in &out {
                    let mut drawn = String::new();
                    draw_text(&text, row, &mut |_, c| {
                        drawn.push(c);
                        Flow::More
                    });
                    assert_eq!(
                        drawn,
                        full[row.span.start..row.span.end],
                        "{width} {text:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_rows_of_a_dropped_entry_are_none_and_its_record_is_gone() {
        let mut page = Page::new(Conversation::new(64 * 2, 64), words());
        let a = page.store.push_note(&"a".repeat(64)).unwrap();
        assert_eq!(page.item_rows(a, 10), 7);
        let mut out = Vec::new();
        page.rows_of(a, 10, 0..1, &mut out);
        let row = out[0];
        assert_eq!(drawn(&page, a, &row), "a".repeat(10));
        assert!(!page.has_item(EntryId::DROPPED_NOTICE));
        let b = page.store.push_note(&"b".repeat(128)).unwrap();
        assert!(!page.has_item(a));
        assert!(page.has_item(EntryId::DROPPED_NOTICE));
        assert_eq!(page.item_rows(a, 10), 0);
        page.rows_of(a, 10, 0..7, &mut out);
        assert!(out.is_empty());
        assert_eq!(drawn(&page, a, &row), "");
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].id, b);
    }

    #[test]
    fn a_stop_inside_the_written_line_ends_the_read() {
        use crate::tasking::session::Session;
        use maknae_client::Standing;
        let mut conv = Conversation::new(1 << 16, 4096);
        let mut session = Session::new("hobi", Standing::Enrolled, false);
        session.enter(Zeroizing::new("/help".into()), 0, &mut conv);
        let mut read = String::new();
        shown(&conv, session.words(), conv.last().unwrap(), &mut |piece| {
            read.push_str(piece);
            Flow::Stop
        });
        assert_eq!(read, "/");
    }

    #[test]
    fn an_entry_past_the_newest_has_no_rows() {
        let mut page = Page::new(Conversation::new(1 << 16, 4096), words());
        page.store.push_note("one").unwrap();
        let mut longer = Conversation::new(1 << 16, 4096);
        longer.push_note("one").unwrap();
        let past = longer.push_note("two").unwrap();
        assert_eq!(page.store.next(page.store.last().unwrap()), None);
        assert_eq!(page.item_rows(past, 10), 0);
        let mut out = Vec::new();
        page.rows_of(past, 10, 0..1, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn an_entry_is_seen_once_every_row_was_drawn_and_not_before() {
        let mut page = Page::new(Conversation::new(1 << 16, 4096), words());
        let id = page.store.push_note("one\ntwo\nthree\nfour").unwrap();
        let n = page.item_rows(id, 10);
        assert_eq!(n, 4);
        page.mark_rows(id, 10, 1..n);
        assert_eq!(page.store.is_seen(id), Some(false));
        page.mark_rows(id, 10, 0..1);
        assert_eq!(page.store.is_seen(id), Some(true));

        let other = page.store.push_note("five\nsix").unwrap();
        page.mark_rows(other, 10, 1..2);
        page.mark_rows(other, 20, 0..1);
        assert_eq!(page.store.is_seen(other), Some(false));
        page.mark_rows(other, 20, 1..2);
        assert_eq!(page.store.is_seen(other), Some(true));
    }

    #[test]
    fn a_report_under_its_lead_wraps_and_resumes_as_one_text() {
        use crate::tasking::session::Session;
        use maknae_client::{Answer, Standing};
        use maknae_proto::{
            SecretText, TaskCursor, TaskId, TaskRef, TaskReportPage, TaskReportView,
        };
        let mut session = Session::new("hobi", Standing::Enrolled, false);
        let mut conv = Conversation::new(1 << 20, 4096);
        assert!(session.next_op(0, &conv).is_some());
        let report = TaskReportView {
            task: TaskRef::from_id(&TaskId([1; 16])),
            agent: "hobi".into(),
            close: None,
            text: SecretText::from(Zeroizing::new("\tab\n".repeat(300))),
            at_secs: 0,
            cursor: TaskCursor::from_seq(1),
        };
        let page = TaskReportPage {
            entries: vec![report],
            next: None,
        };
        session.done(Ok(Answer::Reports(page)), 0, &mut conv);
        let id = conv.last().unwrap();
        let mut page = Page::new(conv, session.words().clone());
        let full = shown_text(&page.store, id);
        assert!(
            full.starts_with("hobi #1 · while you were away\n        ab\n        ab\n"),
            "{full:?}"
        );
        let width = 5;
        let mut want = Vec::new();
        rows_for(&full, width, &mut want);
        let total = page.item_rows(id, width);
        assert_eq!(total as usize, want.len());
        assert!(total > 2 * CHECKPOINT_ROWS, "{total}");
        let mut out = Vec::new();
        for r in 0..total {
            page.rows_of(id, width, r..r + 1, &mut out);
            let span = want[r as usize];
            assert_eq!(out.len(), 1, "row {r}");
            assert_eq!(out[0].span, span, "row {r}");
            assert_eq!(
                drawn(&page, id, &out[0]),
                full[span.start..span.end],
                "row {r}"
            );
        }
    }
}
