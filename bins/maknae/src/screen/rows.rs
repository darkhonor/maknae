use super::wrap::{cell_width, RowSpan, Wrapper};
use crate::screen::escape::{display_piece, DISPLAY_PIECE_MAX};
use crate::screen::markdown::{
    layout, layout_bytes_max, Face, Layout, Line, Marks, Piece, What, FORMAT_SOURCE_MAX,
};
use crate::tasking::text::Words;
use maknae_client::{Body, Conversation, EntryId, Escaper, FixedText, Flow};
use std::collections::VecDeque;
use std::ops::Range;
use zeroize::Zeroizing;

pub(crate) const EARLIER_OUTPUT_DROPPED: &str = "earlier output dropped";
const CHECKPOINT_ROWS: u32 = 64;
const TAB_STOP: usize = 8;
const TAB_SPACES: &str = "        ";
const LAYOUTS_BYTES_MAX: usize = 8 * 1024 * 1024;
const _: () = assert!(2 * layout_bytes_max(FORMAT_SOURCE_MAX) <= LAYOUTS_BYTES_MAX);

/// A place in an entry's shown text: `shown` is its offset there, `source` the
/// offset of the character whose piece holds it, `col` the tab column before
/// that character, and `skip` the bytes of its piece before it. On `line` 0,
/// the entry's line and then its stored text as sent, `source` is an offset
/// in them. On line `n` of a formatted report, the character is in piece
/// `piece` of its layout's line `n - 1`, `source` is an offset in that piece,
/// and `shown` counts from the line's start.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Mark {
    shown: usize,
    source: usize,
    col: usize,
    skip: u8,
    line: u32,
    piece: u32,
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
                ..at
            };
            if (self.each)(at, rest) == Flow::Stop {
                return Flow::Stop;
            }
        }
        Flow::More
    }
}

/// Hands `to` the line `words` write for entry `id` from `from`; the line's
/// length, and whether `to` asked for more.
fn read_line(
    store: &Conversation,
    words: &Words,
    id: EntryId,
    from: usize,
    to: &mut Shown<'_>,
) -> (usize, Flow) {
    let Some(body) = store.body(id) else {
        return (0, Flow::Stop);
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
    (line_len, flow)
}

/// Hands `to` what entry `id` shows from `from`: the line `words` write for
/// it, then its stored text.
fn read_from(store: &Conversation, words: &Words, id: EntryId, from: usize, to: &mut Shown<'_>) {
    let (line_len, flow) = read_line(store, words, id, from, to);
    if flow == Flow::More {
        store.read(id, from.saturating_sub(line_len), to);
    }
}

fn line_len(store: &Conversation, words: &Words, id: EntryId) -> usize {
    let Some(body) = store.body(id) else {
        return 0;
    };
    let mut len = 0;
    words.line(store.who(id), &body, &mut |piece| len += piece.len());
    len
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

/// Hands on to `to` the first `left` bytes of a text.
struct Upto<'t, 'f> {
    left: usize,
    to: &'t mut Shown<'f>,
}

impl Escaper for Upto<'_, '_> {
    fn raw(&mut self, text: &str) -> Flow {
        let Some(part) = text.get(..self.left.min(text.len())) else {
            return Flow::Stop;
        };
        self.left -= part.len();
        if self.to.raw(part) == Flow::Stop || self.left == 0 {
            Flow::Stop
        } else {
            Flow::More
        }
    }
}

/// Hands `to` what `what` shows from byte `from` of its text.
fn read_piece(
    store: &Conversation,
    id: EntryId,
    layout: &Layout,
    what: &What,
    from: usize,
    to: &mut Shown<'_>,
) {
    match what {
        What::Source(at) => {
            let mut upto = Upto {
                left: at.len().saturating_sub(from),
                to,
            };
            store.read(id, at.start as usize + from, &mut upto);
        }
        What::Decoded { at, len, .. } => {
            to.raw(layout.decoded(*at, *len).get(from..).unwrap_or_default());
        }
        What::Maknae(word) => {
            to.raw(word.text().get(from..).unwrap_or_default());
        }
        What::Pad(n) => {
            for _ in from..usize::from(*n) {
                if to.raw(" ") == Flow::Stop {
                    return;
                }
            }
        }
        What::Rule => {}
    }
}

/// Hands `each` the characters of `line`'s text from `from`; the mark where they end.
fn line_chars(
    store: &Conversation,
    id: EntryId,
    layout: &Layout,
    line: &Line,
    from: Mark,
    each: &mut dyn FnMut(Mark, char) -> Flow,
) -> Mark {
    let mut at = from;
    let mut flow = Flow::More;
    let pieces = layout.text(line);
    for piece in pieces.get(from.piece as usize..).unwrap_or_default() {
        let start = at;
        at = each_char(
            start,
            &mut |mark, c| {
                flow = each(mark, c);
                flow
            },
            |to| read_piece(store, id, layout, &piece.what, start.source, to),
        );
        if flow == Flow::Stop {
            return at;
        }
        at = Mark {
            piece: at.piece + 1,
            source: 0,
            ..at
        };
    }
    at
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

/// One row of an entry: its span in the shown text of the entry or, on a
/// formatted report, of its line, and where it starts.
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

/// What an entry's rows are read from: a layout when it is drawn formatted.
struct Text<'p> {
    store: &'p Conversation,
    words: &'p Words,
    id: EntryId,
    /// The bytes of the line `words` write for it.
    head: usize,
    layout: Option<&'p Layout>,
}

impl<'p> Text<'p> {
    /// The layout line `row` is on, when it is on one.
    fn line(&self, row: &Row) -> Option<(&'p Layout, &'p Line)> {
        let layout = self.layout?;
        let at = row.from.line.checked_sub(1)?;
        Some((layout, layout.lines().get(at as usize)?))
    }

    /// Hands `each` the rows at `width` from row `row`, which starts at
    /// `from`, each with its place, until it says stop; `carried` is row
    /// `row`'s place when the walk resumes there, else 0.
    fn rows(
        &self,
        width: u16,
        from: Mark,
        mut row: u32,
        mut carried: usize,
        each: &mut dyn FnMut(u32, Row, usize) -> Flow,
    ) {
        let (store, words, id, head) = (self.store, self.words, self.id, self.head);
        let Some(layout) = self.layout else {
            wrap_rows(
                width,
                from,
                row,
                false,
                |from, each| chars_from(store, words, id, from, each),
                &mut |k, r| each(k, r, r.from.source.checked_sub(head).map_or(0, |s| s + 1)),
            );
            return;
        };
        let mut flow = Flow::More;
        if from.line == 0 {
            wrap_rows(
                width,
                from,
                row,
                false,
                |from, each| {
                    each_char(from, each, |to| {
                        read_line(store, words, id, from.source, to);
                    })
                },
                &mut |k, r| {
                    if r.from.source >= head {
                        return Flow::Stop;
                    }
                    row = k + 1;
                    flow = each(k, r, 0);
                    flow
                },
            );
            if flow == Flow::Stop {
                return;
            }
        }
        let lines = layout.lines();
        for (i, line) in lines
            .iter()
            .enumerate()
            .skip(from.line.saturating_sub(1) as usize)
        {
            if !layout.shows(line, width) {
                continue;
            }
            let n = i as u32 + 1;
            let start = if from.line == n {
                from
            } else {
                Mark {
                    line: n,
                    ..Mark::default()
                }
            };
            let cols = width.saturating_sub(layout.prefix_cols(line));
            let pieces = layout.text(line);
            let next = lines[i..].iter().find(|next| next.at > line.at);
            let own = line.at as usize..next.map_or(usize::MAX, |next| next.at as usize);
            let mut passed = start.piece as usize;
            let mut place = |r: &Row| {
                let at = r.from.piece as usize;
                carried = passed_place(pieces.get(passed..at), &own, carried);
                passed = at;
                let start = if r.from.shown == 0 {
                    (!pieces.is_empty()).then_some(1 + line.at as usize)
                } else {
                    pieces
                        .get(at)
                        .and_then(|piece| start_place(&piece.what, &own, r.from.source))
                };
                carried = start.map_or(carried, |start| carried.max(start));
                carried
            };
            if let [Piece {
                what: What::Rule, ..
            }] = pieces
            {
                let r = Row {
                    span: RowSpan {
                        start: 0,
                        end: usize::from(cols),
                    },
                    from: start,
                };
                if each(row, r, place(&r)) == Flow::Stop {
                    return;
                }
                row += 1;
                continue;
            }
            wrap_rows(
                cols,
                start,
                row,
                false,
                |from, each| line_chars(store, id, layout, line, from, each),
                &mut |k, r| {
                    row = k + 1;
                    flow = each(k, r, place(&r));
                    flow
                },
            );
            if flow == Flow::Stop {
                return;
            }
            carried = passed_place(pieces.get(passed..), &own, carried);
        }
    }
}

/// The place of the byte `offset` into the text `what` shows, when that text
/// starts in the source line `own`.
fn start_place(what: &What, own: &Range<usize>, offset: usize) -> Option<usize> {
    match *what {
        What::Source(ref at) => own
            .contains(&(at.start as usize))
            .then(|| 1 + at.start as usize + offset),
        What::Decoded { source, .. } => own
            .contains(&(source as usize))
            .then_some(1 + source as usize),
        What::Maknae(_) | What::Pad(_) | What::Rule => None,
    }
}

/// `carried` raised to the place of the last byte of each of `pieces` whose
/// text starts in the source line `own`.
fn passed_place(pieces: Option<&[Piece]>, own: &Range<usize>, carried: usize) -> usize {
    let last = |piece: &Piece| match piece.what {
        What::Source(ref at) => own
            .contains(&(at.start as usize))
            .then_some(at.end as usize),
        What::Decoded { source, typed, .. } => own
            .contains(&(source as usize))
            .then_some(source as usize + usize::from(typed)),
        What::Maknae(_) | What::Pad(_) | What::Rule => None,
    };
    pieces
        .unwrap_or_default()
        .iter()
        .filter_map(last)
        .fold(carried, usize::max)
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
    /// The place of each checkpoint's row.
    places: Vec<usize>,
}

enum Format {
    /// Not built yet, or dropped to keep the layouts under [`LAYOUTS_BYTES_MAX`].
    Unknown,
    /// A report `layout` refuses, shown as sent.
    Plain,
    Built {
        layout: Layout,
        order: u64,
    },
}

struct Record {
    id: EntryId,
    /// The rows drawn so far at `Page::drawn_width`, while not yet seen.
    drawn: Option<Range<u32>>,
    index: Option<WrapIndex>,
    format: Format,
}

impl Record {
    fn layout_bytes(&self) -> usize {
        match &self.format {
            Format::Built { layout, .. } => layout.bytes(),
            Format::Unknown | Format::Plain => 0,
        }
    }

    fn order(&self) -> Option<u64> {
        match self.format {
            Format::Built { order, .. } => Some(order),
            Format::Unknown | Format::Plain => None,
        }
    }
}

/// Copies an entry's text into a buffer sized for it.
struct Copied(FixedText);

impl Escaper for Copied {
    fn raw(&mut self, piece: &str) -> Flow {
        match self.0.push_str(piece) {
            Ok(()) => Flow::More,
            Err(_) => Flow::Stop,
        }
    }
}

/// The conversation as rows: the store, each entry's wrap at the width last
/// asked, the layout of each report drawn formatted, and the rows drawn of
/// each entry not yet seen.
pub(crate) struct Page {
    pub store: Conversation,
    words: Words,
    records: VecDeque<Record>,
    drawn_width: u16,
    formatted: bool,
    marks: Marks,
    view: u32,
    /// Layouts built so far.
    built: u64,
    #[cfg(test)]
    formats: usize,
}

impl Page {
    pub(crate) fn new(store: Conversation, words: Words) -> Page {
        Page {
            store,
            words,
            records: VecDeque::new(),
            drawn_width: 0,
            formatted: false,
            marks: Marks {
                console: false,
                surface: true,
                plain: false,
            },
            view: 0,
            built: 0,
            #[cfg(test)]
            formats: 0,
        }
    }

    pub(crate) fn formatted(&self) -> bool {
        self.formatted
    }

    /// Draws reports formatted or as sent.
    pub(crate) fn set_formatted(&mut self, on: bool) {
        if on != self.formatted {
            self.formatted = on;
            self.changed();
        }
    }

    /// Formats reports for a terminal that cannot show what `marks` names.
    pub(crate) fn set_marks(&mut self, marks: Marks) {
        if marks != self.marks {
            self.marks = marks;
            self.changed();
            for record in &mut self.records {
                record.format = Format::Unknown;
            }
        }
    }

    /// Changes whenever the rows do, so rows drawn before do not count after.
    pub(crate) fn view(&self) -> u32 {
        self.view
    }

    /// Forgets the wrap of each report that may be drawn formatted, and the rows
    /// drawn of each entry not yet seen.
    fn changed(&mut self) {
        self.view = self.view.wrapping_add(1);
        for record in &mut self.records {
            if matches!(self.store.body(record.id), Some(Body::Report { .. }))
                && self.store.text_len(record.id) <= FORMAT_SOURCE_MAX
            {
                record.index = None;
            }
            record.drawn = None;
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
                format: Format::Unknown,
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
        self.rows_from(id, width, rows.start, &mut |k, row, _| {
            if rows.contains(&k) {
                out.push(row);
            }
            if out.len() == rows.len() {
                Flow::Stop
            } else {
                Flow::More
            }
        });
    }

    /// Hands the characters of `row` of `id` to `put` with their faces, until
    /// it says stop; on a formatted report, those after the row's prefix.
    pub(crate) fn draw(&mut self, id: EntryId, row: &Row, put: &mut dyn FnMut(Face, char) -> Flow) {
        if id == EntryId::DROPPED_NOTICE {
            let text = EARLIER_OUTPUT_DROPPED
                .get(row.span.start..row.span.end)
                .unwrap_or_default();
            for c in text.chars() {
                if put(Face::default(), c) == Flow::Stop {
                    return;
                }
            }
            return;
        }
        let Some(text) = self.text(id) else {
            return;
        };
        let end = row.span.end;
        let Some((layout, line)) = text.line(row) else {
            chars_from(text.store, text.words, id, row.from, &mut |at, c| {
                if at.shown >= end {
                    return Flow::Stop;
                }
                put(Face::default(), c)
            });
            return;
        };
        let pieces = layout.text(line);
        if let [Piece {
            what: What::Rule,
            face,
        }] = pieces
        {
            for _ in 0..end {
                if put(*face, '─') == Flow::Stop {
                    return;
                }
            }
            return;
        }
        line_chars(text.store, id, layout, line, row.from, &mut |at, c| {
            if at.shown >= end {
                return Flow::Stop;
            }
            let face = pieces
                .get(at.piece as usize)
                .map_or(Face::default(), |piece| piece.face);
            put(face, c)
        });
    }

    /// Hands the prefix of `row` of `id` to `put` with its faces, until it
    /// says stop; the columns it takes.
    pub(crate) fn prefix(
        &mut self,
        id: EntryId,
        row: &Row,
        put: &mut dyn FnMut(Face, char) -> Flow,
    ) -> u16 {
        let Some(text) = self.text(id) else {
            return 0;
        };
        let Some((layout, line)) = text.line(row) else {
            return 0;
        };
        let pieces = if row.from.shown == 0 {
            layout.first(line)
        } else {
            layout.rest(line)
        };
        let mut flow = Flow::More;
        for piece in pieces {
            each_char(
                Mark::default(),
                &mut |_, c| {
                    flow = put(piece.face, c);
                    flow
                },
                |to| read_piece(text.store, id, layout, &piece.what, 0, to),
            );
            if flow == Flow::Stop {
                break;
            }
        }
        layout.prefix_cols(line)
    }

    /// Whether `row` of `id` is drawn on the surface colour: a line of a code block.
    pub(crate) fn ground(&mut self, id: EntryId, row: &Row) -> bool {
        self.text(id)
            .and_then(|text| text.line(row))
            .is_some_and(|(_, line)| line.ground)
    }

    /// Where row `row` of `id` at `width` is in its text, the same in either
    /// view: on a report, 0 on the line `words` write for it, else 1 + the
    /// offset of a character of its text; on any other entry, the row.
    pub(crate) fn place(&mut self, id: EntryId, width: u16, row: u32) -> usize {
        if !self.is_report(id) {
            return row as usize;
        }
        let row = row.min(self.item_rows(id, width).saturating_sub(1));
        let mut place = 0;
        self.rows_from(id, width, row, &mut |k, _, p| {
            place = p;
            if k < row {
                Flow::More
            } else {
                Flow::Stop
            }
        });
        place
    }

    /// The first row of `id` at `width` with the largest place not past `place`.
    pub(crate) fn row_at(&mut self, id: EntryId, width: u16, place: usize) -> u32 {
        if !self.is_report(id) {
            return u32::try_from(place).unwrap_or(u32::MAX);
        }
        let from = self.index(id, width).map_or(0, |index| {
            let places = &index.places;
            let past = places.partition_point(|&p| p <= place);
            let last = past.checked_sub(1).map_or(0, |at| places[at]);
            places.partition_point(|&p| p < last).saturating_sub(1)
        });
        let (mut at, mut last) = (0, None);
        self.rows_from(id, width, from as u32 * CHECKPOINT_ROWS, &mut |k, _, p| {
            if p > place {
                return Flow::Stop;
            }
            if last != Some(p) {
                (at, last) = (k, Some(p));
            }
            Flow::More
        });
        at
    }

    fn is_report(&self, id: EntryId) -> bool {
        matches!(self.store.body(id), Some(Body::Report { .. }))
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

    /// Hands `each` the rows of `id` at `width`, each with its place, from the
    /// checkpoint before row `row` on, until it says stop.
    fn rows_from(
        &mut self,
        id: EntryId,
        width: u16,
        row: u32,
        each: &mut dyn FnMut(u32, Row, usize) -> Flow,
    ) {
        let checkpoint = (row / CHECKPOINT_ROWS) as usize;
        let Some((from, place)) = self
            .index(id, width)
            .and_then(|i| Some((*i.checkpoints.get(checkpoint)?, *i.places.get(checkpoint)?)))
        else {
            return;
        };
        if let Some(text) = self.text(id) {
            text.rows(
                width,
                from,
                checkpoint as u32 * CHECKPOINT_ROWS,
                place,
                each,
            );
        }
    }

    fn index(&mut self, id: EntryId, width: u16) -> Option<&WrapIndex> {
        let at = self.record_at(id)?;
        let fresh = self.records[at]
            .index
            .as_ref()
            .is_some_and(|i| i.width == width);
        if !fresh {
            let text = self.text(id)?;
            let mut rows = 0u32;
            let (mut checkpoints, mut places) = (Vec::new(), Vec::new());
            text.rows(width, Mark::default(), 0, 0, &mut |k, row, place| {
                if k.is_multiple_of(CHECKPOINT_ROWS) {
                    checkpoints.push(row.from);
                    places.push(place);
                }
                rows = k + 1;
                Flow::More
            });
            self.records[at].index = Some(WrapIndex {
                width,
                rows,
                checkpoints,
                places,
            });
        }
        self.records[at].index.as_ref()
    }

    /// What entry `id`'s rows are read from, its layout built if it is drawn formatted.
    fn text(&mut self, id: EntryId) -> Option<Text<'_>> {
        let at = self.record_at(id)?;
        let formatted = self.format(at);
        let layout = match &self.records[at].format {
            Format::Built { layout, .. } if formatted => Some(layout),
            _ => None,
        };
        Some(Text {
            store: &self.store,
            words: &self.words,
            id,
            head: line_len(&self.store, &self.words, id),
            layout,
        })
    }

    /// Whether the entry at record `at` is drawn formatted, its layout built
    /// when it has none.
    fn format(&mut self, at: usize) -> bool {
        let id = self.records[at].id;
        if !self.formatted || !matches!(self.store.body(id), Some(Body::Report { .. })) {
            return false;
        }
        if matches!(self.records[at].format, Format::Unknown) {
            self.records[at].format = self.build(id);
            self.budget(at);
        }
        matches!(self.records[at].format, Format::Built { .. })
    }

    fn build(&mut self, id: EntryId) -> Format {
        let len = self.store.text_len(id);
        if len > FORMAT_SOURCE_MAX {
            return Format::Plain;
        }
        #[cfg(test)]
        {
            self.formats += 1;
        }
        let mut copy = Copied(FixedText::with_capacity(len));
        self.store.read(id, 0, &mut copy);
        let built = (copy.0.len() == len)
            .then(|| layout(copy.0.as_str(), self.marks))
            .flatten();
        match built {
            Some(layout) => {
                self.built += 1;
                Format::Built {
                    layout,
                    order: self.built,
                }
            }
            None => Format::Plain,
        }
    }

    /// Drops the layouts built longest ago, never the one at record `kept`,
    /// until they hold at most [`LAYOUTS_BYTES_MAX`]; a dropped one is built
    /// again, to the same rows, when it is next read.
    fn budget(&mut self, kept: usize) {
        for _ in 0..self.records.len() {
            if self.records.iter().map(Record::layout_bytes).sum::<usize>() <= LAYOUTS_BYTES_MAX {
                return;
            }
            let oldest = (0..self.records.len())
                .filter(|&at| at != kept)
                .filter_map(|at| Some((self.records[at].order()?, at)))
                .min();
            let Some((_, at)) = oldest else {
                return;
            };
            self.records[at].format = Format::Unknown;
        }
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
    let id = push_closing(store, text, None);
    assert!(matches!(store.body(id), Some(Body::Report { .. })));
    id
}

/// Pushes a report of `text` on task #1 that closes it with `close`, as [`push_report`] does.
#[cfg(test)]
pub(crate) fn push_closing(
    store: &mut Conversation,
    text: &str,
    close: Option<maknae_proto::TaskClose>,
) -> EntryId {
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
        close,
        text: SecretText::from(Zeroizing::new(text.into())),
        at_secs: 0,
        cursor: TaskCursor::from_seq(1),
    };
    let page = TaskReportPage {
        entries: vec![report],
        next: None,
    };
    session.done(Ok(Answer::Reports(page)), 0, store);
    store.last().unwrap()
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
    use crate::screen::markdown::{
        hostile_markdown, layout, Face, Layout, Marks, Piece, Tone, What, FORMAT_SOURCE_MAX,
    };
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

    fn drawn(page: &mut Page, id: EntryId, row: &Row) -> String {
        let mut text = String::new();
        page.draw(id, row, &mut |_, c| {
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
                    drawn(&mut page, id, &out[0]),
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
                assert_eq!(drawn(&mut page, id, row), text);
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
                let drawn = drawn(&mut page, id, row);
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
                        assert_eq!(drawn(&mut page, id, row), full[span.start..span.end]);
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
        assert_eq!(drawn(&mut page, a, &row), "a".repeat(10));
        assert!(!page.has_item(EntryId::DROPPED_NOTICE));
        let b = page.store.push_note(&"b".repeat(128)).unwrap();
        assert!(!page.has_item(a));
        assert!(page.has_item(EntryId::DROPPED_NOTICE));
        assert_eq!(page.item_rows(a, 10), 0);
        page.rows_of(a, 10, 0..7, &mut out);
        assert!(out.is_empty());
        assert_eq!(drawn(&mut page, a, &row), "");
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
                drawn(&mut page, id, &out[0]),
                full[span.start..span.end],
                "row {r}"
            );
        }
    }

    const SHOWN: Marks = Marks {
        console: false,
        surface: true,
        plain: false,
    };
    const CONSOLE: Marks = Marks {
        console: true,
        ..SHOWN
    };
    const HEAD: &str = "hobi #1 · while you were away";

    fn formatted_page() -> Page {
        let mut page = Page::new(Conversation::new(1 << 22, 4096), words());
        page.set_formatted(true);
        page
    }

    fn all_rows(page: &mut Page, id: EntryId, width: u16) -> Vec<Row> {
        let total = page.item_rows(id, width);
        let mut out = Vec::new();
        page.rows_of(id, width, 0..total, &mut out);
        assert_eq!(out.len(), total as usize);
        out
    }

    /// `row` of `id` as it is seen: its prefix, then its text.
    fn row_text(page: &mut Page, id: EntryId, row: &Row) -> String {
        let mut text = String::new();
        page.prefix(id, row, &mut |_, c| {
            text.push(c);
            Flow::More
        });
        page.draw(id, row, &mut |_, c| {
            text.push(c);
            Flow::More
        });
        text
    }

    fn shown_rows(page: &mut Page, id: EntryId, width: u16) -> Vec<String> {
        all_rows(page, id, width)
            .iter()
            .map(|row| row_text(page, id, row))
            .collect()
    }

    fn faced(page: &mut Page, id: EntryId, row: &Row) -> Vec<(Face, char)> {
        let mut out = Vec::new();
        page.draw(id, row, &mut |face, c| {
            out.push((face, c));
            Flow::More
        });
        out
    }

    fn sent_rows(page: &mut Page, id: EntryId, width: u16) -> Vec<String> {
        let on = page.formatted();
        page.set_formatted(false);
        let rows = shown_rows(page, id, width);
        page.set_formatted(on);
        rows
    }

    #[test]
    fn a_page_starts_as_sent_and_only_reports_are_formatted() {
        let md = "# Head\n\n- **a** *b*\n- `c`\n\n> q\n";
        let mut page = Page::new(Conversation::new(1 << 20, 4096), words());
        assert!(!page.formatted());
        let request = push_request(&mut page.store, md);
        let note = page.store.push_note(md).unwrap();
        let closed = push_closing(&mut page.store, md, Some(maknae_proto::TaskClose::Stopped));
        assert!(matches!(page.store.body(closed), Some(Body::Closed { .. })));
        let report = push_report(&mut page.store, md);
        let ids = [request, note, closed, report];
        let sent: Vec<Vec<String>> = ids
            .iter()
            .map(|&id| shown_rows(&mut page, id, 40))
            .collect();
        assert_eq!(
            sent[3],
            [HEAD, "# Head", "", "- **a** *b*", "- `c`", "", "> q", ""]
        );
        page.set_formatted(true);
        assert!(page.formatted());
        for (id, rows) in ids.iter().zip(&sent).take(3) {
            assert_eq!(&shown_rows(&mut page, *id, 40), rows, "{id:?}");
        }
        assert_eq!(
            shown_rows(&mut page, report, 40),
            [HEAD, "Head", "", "• a b", "• c", "", "▎ q"]
        );
        page.set_formatted(false);
        assert_eq!(shown_rows(&mut page, report, 40), sent[3]);
    }

    #[test]
    fn a_formatted_report_wraps_each_line_inside_its_prefix() {
        let para: Vec<String> = (0..40).map(|i| format!("w{i}")).collect();
        let para = para.join(" ");
        let mut page = formatted_page();
        let id = push_report(&mut page.store, &format!("- > {para}\n"));
        let rows = all_rows(&mut page, id, 40);
        let texts: Vec<String> = rows
            .iter()
            .map(|row| row_text(&mut page, id, row))
            .collect();
        assert!(texts.len() > 4, "{texts:?}");
        assert_eq!(texts[0], HEAD);
        assert_eq!(texts[0], sent_rows(&mut page, id, 40)[0]);
        let mut words = Vec::new();
        for (k, text) in texts.iter().enumerate().skip(1) {
            let prefix = if k == 1 { "• ▎ " } else { "  ▎ " };
            let rest = text
                .strip_prefix(prefix)
                .unwrap_or_else(|| panic!("row {k}: {text:?}"));
            assert!(placed_whole(text, 40), "{text:?}");
            if let Some(next) = texts.get(k + 1) {
                let next = next["  ▎ ".len()..].split(' ').next().unwrap();
                let longer = format!("{} {next}", text.trim_end());
                assert!(!placed_whole(&longer, 40), "row {k} could hold {next}");
            }
            words.push(rest.trim_end().to_string());
        }
        assert_eq!(words.join(" "), para);
        let cols: Vec<u16> = rows
            .iter()
            .map(|row| page.prefix(id, row, &mut |_, _| Flow::More))
            .collect();
        assert_eq!(cols[0], 0);
        assert!(cols[1..].iter().all(|&c| c == 4), "{cols:?}");

        let narrow = shown_rows(&mut page, id, 0);
        let text_at = narrow.iter().position(|t| t.starts_with("• ▎ ")).unwrap();
        let head: String = narrow[..text_at].concat();
        assert_eq!(head.replace(' ', ""), HEAD.replace(' ', ""));
        let mut body = String::new();
        for (k, text) in narrow.iter().enumerate().skip(text_at) {
            let prefix = if k == text_at { "• ▎ " } else { "  ▎ " };
            let rest = text
                .strip_prefix(prefix)
                .unwrap_or_else(|| panic!("{text:?}"));
            assert_eq!(rest.trim_end().chars().count(), 1, "{text:?}");
            body.push_str(rest.trim_end());
        }
        assert_eq!(body, para.replace(' ', ""));
    }

    #[test]
    fn a_formatted_row_hands_each_character_its_face() {
        let mut page = formatted_page();
        let md = "# Big\n\nsome **bold** and `code`\n\n```\nfn x()\n```\n\n---\n";
        let id = push_report(&mut page.store, md);
        let rows = all_rows(&mut page, id, 40);
        let texts: Vec<String> = rows
            .iter()
            .map(|row| row_text(&mut page, id, row))
            .collect();
        let rule = "─".repeat(40);
        assert_eq!(
            texts,
            [
                HEAD,
                "Big",
                "",
                "some bold and code",
                "",
                "fn x()",
                "",
                rule.as_str()
            ]
        );
        let plain = Face::default();
        let bold = Face {
            bold: true,
            ..plain
        };
        let code = Face {
            code: true,
            tone: Tone::Code,
            ..plain
        };
        let line = Face {
            tone: Tone::Line,
            ..plain
        };
        let runs = |runs: &[(Face, &str)]| -> Vec<(Face, char)> {
            runs.iter()
                .flat_map(|(face, text)| text.chars().map(|c| (*face, c)))
                .collect()
        };
        assert_eq!(faced(&mut page, id, &rows[0]), runs(&[(plain, HEAD)]));
        assert_eq!(faced(&mut page, id, &rows[1]), runs(&[(bold, "Big")]));
        assert_eq!(
            faced(&mut page, id, &rows[3]),
            runs(&[
                (plain, "some "),
                (bold, "bold"),
                (plain, " and "),
                (code, "code")
            ])
        );
        assert_eq!(faced(&mut page, id, &rows[5]), runs(&[(plain, "fn x()")]));
        assert_eq!(faced(&mut page, id, &rows[7]), runs(&[(line, &rule)]));
        let ground: Vec<bool> = rows.iter().map(|row| page.ground(id, row)).collect();
        assert_eq!(
            ground,
            [false, false, false, false, false, true, false, false]
        );
        assert_eq!(
            shown_rows(&mut page, id, 12).last().unwrap(),
            &"─".repeat(12)
        );

        let quote = push_report(&mut page.store, "> q");
        let rows = all_rows(&mut page, quote, 40);
        let laid = layout("> q", SHOWN).unwrap();
        let bar = laid.first(&laid.lines()[0])[0].face;
        let mut prefix = Vec::new();
        let cols = page.prefix(quote, &rows[1], &mut |face, c| {
            prefix.push((face, c));
            Flow::More
        });
        assert_eq!(cols, 2);
        assert_eq!(prefix, [(bar, '▎'), (bar, ' ')]);
        assert_eq!(bar.tone, Tone::Line);
        let mut head = Vec::new();
        assert_eq!(
            page.prefix(quote, &rows[0], &mut |face, c| {
                head.push((face, c));
                Flow::More
            }),
            0
        );
        assert!(head.is_empty());
        assert!(!page.ground(quote, &rows[1]));
    }

    #[test]
    fn rows_found_through_a_checkpoint_match_a_full_wrap_when_formatted() {
        let mut text = String::new();
        for _ in 0..40 {
            text.push_str(&format!("> {}\n\n", "\u{1b}a".repeat(6)));
        }
        text.push_str("```\n");
        for _ in 0..90 {
            text.push_str("ab\tc\td\n");
        }
        text.push_str("```\n");
        let (mut in_escape, mut in_tab) = (false, false);
        for width in [6, 7, 9, 40] {
            let mut page = formatted_page();
            let id = push_report(&mut page.store, &text);
            let full = all_rows(&mut page, id, width);
            let drawn: Vec<String> = full.iter().map(|r| row_text(&mut page, id, r)).collect();
            let total = full.len() as u32;
            assert!(total > 200, "{width} {total}");
            let mut out = Vec::new();
            for r in 0..total {
                page.rows_of(id, width, r..r + 1, &mut out);
                assert_eq!(out, [full[r as usize]], "{width} row {r}");
                assert_eq!(row_text(&mut page, id, &out[0]), drawn[r as usize]);
            }
            let edges = (1..=total / CHECKPOINT_ROWS).flat_map(|k| {
                let at = k * CHECKPOINT_ROWS;
                [at - 1..(at + 1).min(total), at..(at + 2).min(total)]
            });
            for range in edges.chain([0..total, 3..total, total - 1..total + 5]) {
                page.rows_of(id, width, range.clone(), &mut out);
                let end = (range.end.min(total)) as usize;
                assert_eq!(out, full[range.start as usize..end], "{width} {range:?}");
            }
            let laid = layout(&text, SHOWN).unwrap();
            let index = page.records[0].index.as_ref().unwrap();
            assert_eq!(index.rows, total);
            for mark in index
                .checkpoints
                .iter()
                .filter(|m| m.line > 0 && m.skip > 0)
            {
                if laid.lines()[mark.line as usize - 1].ground {
                    in_tab = true;
                } else {
                    in_escape = true;
                }
            }
        }
        assert!(in_escape && in_tab, "{in_escape} {in_tab}");
    }

    /// What `pieces` show, each character as the page hands it on: escaped,
    /// and a tab as the spaces to the next stop from the start of the line.
    fn rendered(src: &str, laid: &Layout, pieces: &[Piece]) -> String {
        let (mut out, mut col) = (String::new(), 0);
        let mut buf = [0; DISPLAY_PIECE_MAX];
        for piece in pieces {
            let text = match &piece.what {
                What::Source(at) => src[at.start as usize..at.end as usize].to_string(),
                What::Decoded { at, len, .. } => laid.decoded(*at, *len).to_string(),
                What::Maknae(word) => word.text().to_string(),
                What::Pad(n) => " ".repeat(usize::from(*n)),
                What::Rule => String::new(),
            };
            for c in text.chars() {
                assert!(c != '\n' && c != '\r', "{src:?}");
                if c == '\t' {
                    let n = TAB_STOP - col % TAB_STOP;
                    out.push_str(&" ".repeat(n));
                    col += n;
                } else {
                    out.push_str(display_piece(c, &mut buf));
                    col += cell_width(c);
                }
            }
        }
        out
    }

    /// `src` as sent, each character escaped, a tab to its stop.
    fn rendered_sent(src: &str) -> String {
        let (mut out, mut col) = (String::new(), 0);
        let mut buf = [0; DISPLAY_PIECE_MAX];
        for c in src.chars() {
            match c {
                '\n' => {
                    out.push('\n');
                    col = 0;
                }
                '\t' => {
                    let n = TAB_STOP - col % TAB_STOP;
                    out.push_str(&" ".repeat(n));
                    col += n;
                }
                _ => {
                    out.push_str(display_piece(c, &mut buf));
                    col += cell_width(c);
                }
            }
        }
        out
    }

    fn wrapped(text: &str, width: u16) -> Vec<&str> {
        let mut spans = Vec::new();
        rows_for(text, width, &mut spans);
        spans.iter().map(|s| &text[s.start..s.end]).collect()
    }

    /// The rows a report of `src` is seen in at `width`: the head, then each
    /// line `shows` admits, wrapped on its own inside its prefix.
    fn rows_wanted(src: &str, width: u16) -> Vec<String> {
        let Some(laid) = layout(src, SHOWN) else {
            let full = format!("{HEAD}\n{}", rendered_sent(src));
            return wrapped(&full, width)
                .into_iter()
                .map(String::from)
                .collect();
        };
        let mut rows: Vec<String> = wrapped(HEAD, width).into_iter().map(String::from).collect();
        for line in laid.lines().iter().filter(|line| laid.shows(line, width)) {
            let cols = width.saturating_sub(laid.prefix_cols(line));
            let first = rendered(src, &laid, laid.first(line));
            let rest = rendered(src, &laid, laid.rest(line));
            if matches!(
                laid.text(line),
                [Piece {
                    what: What::Rule,
                    ..
                }]
            ) {
                rows.push(format!("{first}{}", "─".repeat(usize::from(cols))));
                continue;
            }
            let text = rendered(src, &laid, laid.text(line));
            for (k, row) in wrapped(&text, cols).into_iter().enumerate() {
                rows.push(format!("{}{row}", if k == 0 { &first } else { &rest }));
            }
        }
        rows
    }

    #[test]
    fn every_character_of_a_formatted_report_is_on_its_rows() {
        let mut page = formatted_page();
        let (mut tried, mut formatted) = (0, 0);
        for seed in 0..300_u64 {
            let src = hostile_markdown(seed, 1 + (seed as usize * 37) % 300);
            let id = push_report(&mut page.store, &src);
            tried += 1;
            formatted += usize::from(layout(&src, SHOWN).is_some());
            for width in [36, 80] {
                let rows = shown_rows(&mut page, id, width);
                assert_eq!(rows, rows_wanted(&src, width), "{width} {src:?}");
                for row in &rows {
                    assert!(placed_whole(row, width), "{width} {row:?} of {src:?}");
                    assert!(
                        !row.chars().any(maknae_proto::is_display_unsafe),
                        "{row:?} of {src:?}"
                    );
                }
            }
        }
        assert!(formatted * 10 >= tried * 9, "{formatted} of {tried}");
    }

    #[test]
    fn a_table_is_aligned_where_it_fits_and_source_where_it_does_not() {
        let mut page = formatted_page();
        let table = push_report(
            &mut page.store,
            "|name|value|\n|:-|-:|\n|alpha|1|\n|beta|22|\n",
        );
        assert_eq!(
            shown_rows(&mut page, table, 80),
            [
                HEAD,
                "name   value",
                "────────────",
                "alpha      1",
                "beta      22"
            ]
        );
        let (a, b) = ("a".repeat(20), "b".repeat(30));
        let wide = push_report(&mut page.store, &format!("|{a}|{b}|\n|-|-|\n|c|d|\n"));
        let aligned = [
            HEAD.to_string(),
            format!("{a}  {b}"),
            "─".repeat(52),
            format!("c{}  d{}", " ".repeat(19), " ".repeat(29)),
        ];
        assert_eq!(shown_rows(&mut page, wide, 80), aligned);
        assert_eq!(shown_rows(&mut page, wide, 52), aligned);
        let source = format!("|{a}|{b}|");
        assert_eq!(
            shown_rows(&mut page, wide, 51),
            [HEAD, &source[..51], &source[51..], "|-|-|", "|c|d|"]
        );
        let rows = shown_rows(&mut page, wide, 36);
        assert_eq!(rows[1..].concat(), format!("{source}|-|-||c|d|"));
        assert_eq!(rows.len(), 1 + 4);
        assert!(rows.iter().all(|row| placed_whole(row, 36)));

        let quoted = push_report(&mut page.store, "> |abc|de|\n> |-|-|\n> |f|g|\n");
        let rows = shown_rows(&mut page, quoted, 9);
        assert_eq!(
            rows[rows.len() - 3..],
            ["▎ abc  de", "▎ ───────", "▎ f    g "]
        );
        let rows = shown_rows(&mut page, quoted, 8);
        assert_eq!(
            rows[rows.len() - 4..],
            ["▎ |abc|d", "▎ e|", "▎ |-|-|", "▎ |f|g|"]
        );
    }

    #[test]
    fn a_report_is_seen_once_every_formatted_row_was_drawn_and_not_before() {
        let mut page = formatted_page();
        let longer = push_report(&mut page.store, &"![a](b) ".repeat(10));
        let sent = sent_rows(&mut page, longer, 40).len() as u32;
        let total = page.item_rows(longer, 40);
        assert!(total > sent, "{total} {sent}");
        page.mark_rows(longer, 40, 0..sent);
        assert_eq!(page.store.is_seen(longer), Some(false));
        page.mark_rows(longer, 40, sent..total - 1);
        assert_eq!(page.store.is_seen(longer), Some(false));
        page.mark_rows(longer, 40, total - 1..total);
        assert_eq!(page.store.is_seen(longer), Some(true));

        let shorter = push_report(&mut page.store, "```\nx\n```\n");
        let sent = sent_rows(&mut page, shorter, 40).len() as u32;
        let total = page.item_rows(shorter, 40);
        assert_eq!(total, 2);
        assert!(sent > total, "{sent}");
        page.mark_rows(shorter, 40, 1..total);
        assert_eq!(page.store.is_seen(shorter), Some(false));
        page.mark_rows(shorter, 40, 0..1);
        assert_eq!(page.store.is_seen(shorter), Some(true));
    }

    #[test]
    fn rows_drawn_in_one_view_do_not_count_in_the_other() {
        let mut page = Page::new(Conversation::new(1 << 20, 4096), words());
        let view = page.view();
        page.set_formatted(false);
        page.set_marks(SHOWN);
        assert_eq!(page.view(), view);
        page.set_formatted(true);
        let on = page.view();
        assert_ne!(on, view);
        page.set_formatted(true);
        page.set_marks(SHOWN);
        assert_eq!(page.view(), on);
        page.set_marks(CONSOLE);
        let console = page.view();
        assert!(console != on && console != view);
        page.set_marks(CONSOLE);
        assert_eq!(page.view(), console);
        page.set_formatted(false);
        assert!(![view, on, console].contains(&page.view()));
        page.set_formatted(true);
        page.set_marks(SHOWN);

        let done = push_report(&mut page.store, "# done");
        let n = page.item_rows(done, 40);
        page.mark_rows(done, 40, 0..n);
        assert_eq!(page.store.is_seen(done), Some(true));

        let md = "![a](b) ".repeat(10);
        let id = push_report(&mut page.store, &md);
        let formatted = page.item_rows(id, 40);
        let sent = sent_rows(&mut page, id, 40).len() as u32;
        assert!(formatted > 3 && sent > 2, "{formatted} {sent}");
        page.mark_rows(id, 40, 0..2);
        page.set_formatted(false);
        assert_eq!(page.store.is_seen(id), Some(false));
        page.mark_rows(id, 40, 2..sent);
        assert_eq!(page.store.is_seen(id), Some(false));
        page.set_formatted(true);
        page.set_formatted(false);
        assert_eq!(page.store.is_seen(id), Some(false));
        page.mark_rows(id, 40, 2..sent);
        page.mark_rows(id, 40, 0..2);
        assert_eq!(page.store.is_seen(id), Some(true));

        let other = push_report(&mut page.store, &md);
        page.set_formatted(true);
        page.mark_rows(other, 40, 0..2);
        page.set_marks(CONSOLE);
        let console = page.item_rows(other, 40);
        page.mark_rows(other, 40, 2..console);
        assert_eq!(page.store.is_seen(other), Some(false));
        page.set_marks(CONSOLE);
        page.set_formatted(true);
        page.mark_rows(other, 40, 0..2);
        assert_eq!(page.store.is_seen(other), Some(true));
        assert_eq!(page.store.is_seen(done), Some(true));
    }

    #[test]
    fn a_report_over_the_size_bound_reads_as_sent_in_both_views_and_is_parsed_once() {
        let mut page = formatted_page();
        let lines = "**a**\n".repeat(FORMAT_SOURCE_MAX / 6);
        let over = push_report(&mut page.store, &format!("{lines}**a**"));
        assert_eq!(page.store.text_len(over), FORMAT_SOURCE_MAX + 1);
        let at = push_report(&mut page.store, &format!("{lines}abcd"));
        assert_eq!(page.store.text_len(at), FORMAT_SOURCE_MAX);
        let deep = push_report(&mut page.store, &format!("{}x\n", "- ".repeat(17)));
        assert!(layout(&format!("{}x\n", "- ".repeat(17)), SHOWN).is_none());
        for id in [over, deep] {
            let rows = shown_rows(&mut page, id, 80);
            assert_eq!(rows, sent_rows(&mut page, id, 80));
            assert!(rows
                .iter()
                .any(|row| row.contains("**") || row.contains("- -")));
        }
        assert_eq!(page.formats, 1);
        let rows = shown_rows(&mut page, at, 80);
        assert!(!rows.iter().any(|row| row.contains("**")));
        assert_eq!(page.formats, 2);
        let mut out = Vec::new();
        for width in [80, 40, 120, 0, 80] {
            for id in [over, at, deep] {
                let n = page.item_rows(id, width);
                page.rows_of(id, width, n / 2..n, &mut out);
                for row in &out {
                    row_text(&mut page, id, row);
                    page.ground(id, row);
                }
                let place = page.place(id, width, n / 2);
                page.row_at(id, width, place);
            }
            page.set_formatted(false);
            page.set_formatted(true);
            page.set_marks(SHOWN);
        }
        assert_eq!(page.formats, 2);
        assert_eq!(shown_rows(&mut page, at, 80), rows);
        page.set_marks(CONSOLE);
        for id in [over, at, deep] {
            page.item_rows(id, 80);
        }
        assert_eq!(page.formats, 4);
    }

    fn built(page: &Page, id: EntryId) -> bool {
        page.records
            .iter()
            .any(|r| r.id == id && matches!(r.format, Format::Built { .. }))
    }

    fn held(page: &Page) -> usize {
        page.records.iter().map(Record::layout_bytes).sum()
    }

    /// A report whose layout is about the largest one of its length can be.
    fn densest() -> String {
        "|\u{1}|\n|-|\n\n".repeat(FORMAT_SOURCE_MAX / 9)
    }

    #[test]
    fn layouts_past_the_budget_are_dropped_and_rebuild_to_the_same_rows() {
        let big = densest();
        let bytes = layout(&big, SHOWN).unwrap().bytes();
        let kept = LAYOUTS_BYTES_MAX / bytes;
        assert_eq!(kept, 3, "{bytes}");
        let mut page = formatted_page();
        let ids: Vec<EntryId> = (0..=kept)
            .map(|_| push_report(&mut page.store, &big))
            .collect();
        let first = shown_rows(&mut page, ids[0], 80);
        let mut window = Vec::new();
        page.rows_of(ids[0], 80, 100..110, &mut window);
        for &id in &ids[1..kept] {
            page.item_rows(id, 80);
        }
        assert!(ids[..kept].iter().all(|&id| built(&page, id)));
        page.item_rows(ids[kept], 80);
        assert!(!built(&page, ids[0]) && ids[1..].iter().all(|&id| built(&page, id)));
        assert!(held(&page) <= LAYOUTS_BYTES_MAX);
        assert_eq!(page.formats, kept + 1);

        let texts: Vec<String> = window
            .iter()
            .map(|r| row_text(&mut page, ids[0], r))
            .collect();
        assert_eq!(texts, first[100..110]);
        assert!(built(&page, ids[0]) && !built(&page, ids[1]) && built(&page, ids[kept]));
        assert!(held(&page) <= LAYOUTS_BYTES_MAX);
        assert_eq!(page.formats, kept + 2);
        assert_eq!(shown_rows(&mut page, ids[0], 80), first);
        assert_eq!(page.formats, kept + 2);
        page.rows_of(ids[1], 80, 0..3, &mut window);
        assert!(window.iter().all(|r| !page.ground(ids[1], r)));
        assert!(built(&page, ids[0]) && built(&page, ids[1]) && !built(&page, ids[2]));
        assert_eq!(page.formats, kept + 3);
    }

    #[test]
    fn two_of_the_largest_reports_drawn_in_turn_are_each_parsed_once() {
        let big = densest();
        let mut page = formatted_page();
        let ids = [0, 1].map(|_| push_report(&mut page.store, &big));
        let mut window = Vec::new();
        let mut seen = Vec::new();
        for _ in 0..3 {
            for id in ids {
                let total = page.item_rows(id, 80);
                for rows in [0..20, total - 20..total] {
                    page.rows_of(id, 80, rows, &mut window);
                    let texts: Vec<String> = window
                        .clone()
                        .iter()
                        .map(|row| row_text(&mut page, id, row))
                        .collect();
                    seen.push(texts);
                }
            }
        }
        assert_eq!(seen[0][..4], [HEAD, "\\u{0001}", "────────", ""]);
        assert!(seen
            .iter()
            .skip(4)
            .zip(&seen)
            .all(|(now, then)| now == then));
        assert_eq!(page.formats, 2);
        assert!(ids.iter().all(|&id| built(&page, id)));
    }

    /// The row `row` of `id` at `width` comes to in the other view, which stays.
    fn switched(page: &mut Page, id: EntryId, width: u16, row: u32) -> u32 {
        let place = page.place(id, width, row);
        page.set_formatted(!page.formatted());
        page.row_at(id, width, place)
    }

    fn there_and_back(page: &mut Page, id: EntryId, width: u16, row: u32) -> u32 {
        let there = switched(page, id, width, row);
        switched(page, id, width, there)
    }

    #[test]
    fn a_place_finds_the_row_with_the_same_text_in_the_other_view() {
        let md = "# Title\n\n- one\n- two\n  - nested\n\n> quoted\n\n|a|b|\n|-|-|\n|c|d|\n";
        let mut page = formatted_page();
        let id = push_report(&mut page.store, md);
        assert_eq!(
            shown_rows(&mut page, id, 80),
            [
                HEAD,
                "Title",
                "",
                "• one",
                "• two",
                "  • nested",
                "",
                "▎ quoted",
                "",
                "a  b",
                "────",
                "c  d"
            ]
        );
        assert_eq!(
            sent_rows(&mut page, id, 80),
            [
                HEAD,
                "# Title",
                "",
                "- one",
                "- two",
                "  - nested",
                "",
                "> quoted",
                "",
                "|a|b|",
                "|-|-|",
                "|c|d|",
                ""
            ]
        );
        let to_sent: Vec<u32> = (0..12)
            .map(|row| {
                page.set_formatted(true);
                switched(&mut page, id, 80, row)
            })
            .collect();
        assert_eq!(to_sent, [0, 1, 1, 3, 4, 5, 5, 7, 7, 9, 10, 11]);
        let to_formatted: Vec<u32> = (0..13)
            .map(|row| {
                page.set_formatted(false);
                switched(&mut page, id, 80, row)
            })
            .collect();
        assert_eq!(to_formatted, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 11]);
        page.set_formatted(true);
        for row in [0, 1, 3, 4, 5, 7, 9, 10, 11] {
            assert_eq!(there_and_back(&mut page, id, 80, row), row);
            assert_eq!(there_and_back(&mut page, id, 80, row), row);
            assert!(page.formatted());
        }
        for on in [true, false] {
            page.set_formatted(on);
            let mut last = 0;
            for place in 0..md.len() + 3 {
                let row = page.row_at(id, 80, place);
                assert!(row >= last, "{on} {place}");
                last = row;
            }
            assert_eq!(last, page.item_rows(id, 80) - 1);
        }

        let note = page.store.push_note(md).unwrap();
        for on in [true, false] {
            page.set_formatted(on);
            assert_eq!(page.place(note, 80, 3), 3);
            assert_eq!(page.row_at(note, 80, 3), 3);
            assert_eq!(page.row_at(note, 80, 7), 7);
        }

        page.set_formatted(true);
        let para: Vec<String> = (0..400).map(|i| format!("w{i}")).collect();
        let long = push_report(&mut page.store, &format!("> {}\n", para.join(" ")));
        let rows = shown_rows(&mut page, long, 40);
        let first_word = |row: &str| row.split(' ').nth(1).unwrap().to_string();
        let word = first_word(&rows[20]);
        let there = switched(&mut page, long, 40, 20);
        let sent = shown_rows(&mut page, long, 40);
        assert!(
            sent[there as usize].split(' ').any(|w| w == word),
            "{word} {:?}",
            sent[there as usize]
        );
        let back = switched(&mut page, long, 40, there);
        let sent_word = sent[there as usize].split(' ').next().unwrap().to_string();
        assert!(back <= 20, "{back}");
        assert!(
            rows[back as usize].split(' ').any(|w| w == sent_word),
            "{sent_word} {:?}",
            rows[back as usize]
        );

        let mut code = String::from("```\n");
        for n in 1..=60 {
            if n % 20 == 0 {
                code.push('\n');
            } else {
                code.push_str(&format!("line {n}\n"));
            }
        }
        code.push_str("```\n");
        let block = push_report(&mut page.store, &code);
        let rows = shown_rows(&mut page, block, 40);
        let sent = sent_rows(&mut page, block, 40);
        let find =
            |rows: &[String], text: &str| rows.iter().position(|r| r == text).unwrap() as u32;
        let five = find(&rows, "line 5");
        let there = switched(&mut page, block, 40, five);
        assert_eq!(sent[there as usize], "line 5");
        assert_eq!(switched(&mut page, block, 40, there), five);
        let blank = find(&rows, "line 19") + 1;
        assert_eq!(rows[blank as usize], "");
        let there = switched(&mut page, block, 40, blank);
        assert_eq!(sent[there as usize], "line 19");
        let sent_blank = find(&sent, "line 19") + 1;
        assert_eq!(switched(&mut page, block, 40, sent_blank), blank);

        let md = "see [x][r] and more\n\nmiddle\n\n[r]: http://example.com/aaaa/bbbb/cccc\n";
        let linked = push_report(&mut page.store, md);
        let rows = shown_rows(&mut page, linked, 20);
        let see = find(&rows, "see x[r] ");
        let at = see as usize;
        assert_eq!(
            rows[at..at + 6],
            [
                "see x[r] ",
                "<http://example.com/",
                "aaaa/bbbb/cccc> and ",
                "more",
                "",
                "middle"
            ]
        );
        let sent = sent_rows(&mut page, linked, 20);
        let middle = find(&sent, "middle");

        page.set_formatted(false);
        assert_eq!(switched(&mut page, linked, 20, middle), see + 5);
        assert_eq!(
            switched(&mut page, linked, 20, see + 2),
            find(&sent, "see [x][r] and more")
        );
        page.set_formatted(true);
        let label_end = 1 + md.find("] and").unwrap();
        assert_eq!(page.place(linked, 20, see + 1), label_end);
        assert_eq!(page.place(linked, 20, see + 2), label_end);
        assert_eq!(
            page.place(linked, 20, see + 3),
            1 + md.find("more").unwrap()
        );
    }

    /// Rows of `id` at `width` whose round trip from the view `on` lands after
    /// them, or more than one row before them. As sent, rows can be finer:
    /// the trip may also lose the rows before it that go to the same row.
    fn lost(page: &mut Page, id: EntryId, width: u16, on: bool) -> Vec<(u32, u32)> {
        page.set_formatted(on);
        let total = page.item_rows(id, width);
        let mut there = Vec::new();
        for row in 0..total {
            there.push(switched(page, id, width, row));
            page.set_formatted(on);
        }
        let mut lost = Vec::new();
        for row in 0..total {
            let back = there_and_back(page, id, width, row);
            assert_eq!(page.formatted(), on);
            let first = if on {
                row
            } else {
                there
                    .iter()
                    .position(|&t| t == there[row as usize])
                    .unwrap() as u32
            };
            if back > row || back + 1 < first {
                lost.push((row, back));
            }
        }
        lost
    }

    #[test]
    fn a_switch_keeps_the_reader_in_a_paragraph_of_links_and_entities() {
        let mut sources = String::from("Sources:\n");
        for n in 1..=10 {
            sources.push_str(&format!(
                "[issue {n}](https://github.com/example/project/issues/{n}#issuecomment-3141592653)\n"
            ));
        }
        let mut inline = String::new();
        for n in 1..=10 {
            let address = format!("https://example.com/{n:02}/{}", "a".repeat(41));
            assert_eq!(address.len(), 64);
            inline.push_str(&format!("see [link {n}]({address}) and on\n"));
        }
        let definition = "[r]: http://example.com/aaaa/bbbb/cccc/dddd\n";
        let refs: String = (1..=20).map(|n| format!("[see {n}][r]\n")).collect();
        let below = format!("{refs}\n{definition}");
        let above = format!("{definition}\n{refs}");
        let entities = "&#54620;&#44544; ".repeat(90);
        let decoded = "&#54620;&#44544;&#32;".repeat(90);
        let words = "some words on the line that opens a fence ".repeat(12);
        let cut_short = format!("before\n\n```{words}");
        let empty_fence = format!("> ~~~ {words}\n> ~~~\nafter\n");
        let mut page = formatted_page();
        let mut moved = Vec::new();
        for (case, (md, widths)) in [
            (&sources, &[100][..]),
            (&inline, &[76, 100]),
            (&entities, &[40]),
            (&decoded, &[40]),
            (&cut_short, &[40]),
            (&empty_fence, &[40]),
        ]
        .into_iter()
        .enumerate()
        {
            let id = push_report(&mut page.store, md);
            for &width in widths {
                for on in [true, false] {
                    page.set_formatted(on);
                    assert!(
                        shown_rows(&mut page, id, width).len() > 10,
                        "{case} {width}"
                    );
                    let lost = lost(&mut page, id, width, on);
                    if !lost.is_empty() {
                        moved.push((case, width, on, lost));
                    }
                }
            }
        }
        assert_eq!(moved, []);

        for md in [&below, &above] {
            let id = push_report(&mut page.store, md);
            for on in [true, false] {
                page.set_formatted(on);
                let rows = shown_rows(&mut page, id, 40);
                let top = rows.iter().position(|r| r.contains("see 1")).unwrap() as u32;
                let last = rows.iter().rposition(|r| r.contains("see 20")).unwrap() as u32;
                assert!(last > top + 10, "{rows:?}");
                for row in top + 2..=last {
                    assert_ne!(
                        there_and_back(&mut page, id, 40, row),
                        top,
                        "{on} {row} {md:?}"
                    );
                }
            }
        }

        page.set_formatted(true);
        let md = "aaaa &#54620;\n\n[&#54620;](http://example.com/aaaa/bbbb/cccc)\n";
        let id = push_report(&mut page.store, md);
        let rows = shown_rows(&mut page, id, 5);
        let aaaa = rows.iter().position(|r| r == "aaaa ").unwrap();
        assert_eq!(rows[aaaa + 1], "한");
        assert_eq!(
            page.place(id, 5, aaaa as u32 + 1),
            1 + md.find('&').unwrap()
        );
        let rows = shown_rows(&mut page, id, 20);
        let link = rows.iter().position(|r| r == "한 ").unwrap() as u32;
        assert_eq!(rows[link as usize + 1], "<http://example.com/");
        assert_eq!(page.place(id, 20, link + 1), 1 + md.rfind(';').unwrap());
    }

    #[test]
    fn places_never_decrease_down_a_generated_report() {
        let mut page = formatted_page();
        for seed in 0..100_u64 {
            let src = hostile_markdown(seed, 1 + (seed as usize * 53) % 300);
            let id = push_report(&mut page.store, &src);
            for (on, width) in [(true, 36), (true, 80), (false, 36), (false, 80)] {
                page.set_formatted(on);
                let total = page.item_rows(id, width);
                let places: Vec<usize> = (0..total).map(|r| page.place(id, width, r)).collect();
                assert_eq!(places[0], 0, "{src:?}");
                assert!(
                    places.windows(2).all(|w| w[0] <= w[1]),
                    "{on} {width} {src:?}"
                );
                assert!(places.iter().all(|&p| p <= 1 + src.len()), "{src:?}");
                for (row, &place) in places.iter().enumerate() {
                    let first = page.row_at(id, width, place);
                    assert!(first as usize <= row, "{on} {width} {row} {src:?}");
                    assert_eq!(places[first as usize], place, "{on} {width} {row} {src:?}");
                    assert!(first == 0 || places[first as usize - 1] < place);
                }
                if seed % 4 != 0 {
                    continue;
                }
                let blank: Vec<bool> = shown_rows(&mut page, id, width)
                    .iter()
                    .map(|row| row.replace("\\u{000d}", "").trim().is_empty())
                    .collect();
                let mut top: Vec<usize> = Vec::new();
                for row in 0..blank.len() {
                    let joins = row > 0 && (blank[row] || !blank[row - 1]);
                    top.push(if joins { top[row - 1] } else { row });
                }
                for row in 0..total as usize {
                    let back = there_and_back(&mut page, id, width, row as u32) as usize;
                    let above = back < top[row] && blank[back + 1..top[row]].iter().all(|&b| b);
                    assert!(
                        top[back] == top[row] || above,
                        "{on} {width} {row} {back} {src:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_piece_across_the_stores_blocks_is_read_whole_and_no_further() {
        let md = format!("{}**b** c\n\n{}\n", "aaaa ".repeat(60), "d".repeat(150));
        let mut whole = formatted_page();
        let mut split = Page::new(Conversation::new(1 << 16, 64), words());
        split.set_formatted(true);
        let ids = [
            push_report(&mut whole.store, &md),
            push_report(&mut split.store, &md),
        ];
        for width in [7, 12, 40] {
            let rows = shown_rows(&mut whole, ids[0], width);
            assert_eq!(shown_rows(&mut split, ids[1], width), rows);
            assert_eq!(rows.concat().matches("aaaa").count(), 60, "{rows:?}");
            let mut full = Vec::new();
            split.rows_from(ids[1], width, 0, &mut |_, _, place| {
                full.push(place);
                Flow::More
            });
            let places: Vec<usize> = (0..rows.len() as u32)
                .map(|row| split.place(ids[1], width, row))
                .collect();
            assert_eq!(places, full, "{width}");
            let mut window = Vec::new();
            for start in 0..rows.len() as u32 {
                split.rows_of(ids[1], width, start..start + 2, &mut window);
                let texts: Vec<String> = window
                    .clone()
                    .iter()
                    .map(|row| row_text(&mut split, ids[1], row))
                    .collect();
                let end = rows.len().min(start as usize + 2);
                assert_eq!(texts, rows[start as usize..end], "{width} {start}");
            }
        }
    }

    #[test]
    fn a_walk_resumed_at_a_checkpoint_gives_the_places_of_a_full_walk() {
        let mut page = formatted_page();
        for seed in 0..8_u64 {
            let src = hostile_markdown(seed, 400 + (seed as usize * 211) % 1600);
            let id = push_report(&mut page.store, &src);
            for width in [12, 20, 36, 80] {
                for on in [true, false] {
                    page.set_formatted(on);
                    let mut full = Vec::new();
                    page.rows_from(id, width, 0, &mut |_, _, place| {
                        full.push(place);
                        Flow::More
                    });
                    let total = page.item_rows(id, width);
                    assert_eq!(full.len(), total as usize);
                    let resumed: Vec<usize> =
                        (0..total).map(|r| page.place(id, width, r)).collect();
                    assert_eq!(resumed, full, "{on} {width} {src:?}");
                    assert_eq!(page.place(id, width, total), full[total as usize - 1]);
                    assert_eq!(page.place(id, width, u32::MAX), full[total as usize - 1]);
                }
            }
        }
    }

    #[test]
    fn a_switch_keeps_the_wrap_of_an_entry_it_cannot_change() {
        let mut page = Page::new(Conversation::new(1 << 20, 4096), Words::new("hobi"));
        let note = page.store.push_note("a note").unwrap();
        let small = push_report(&mut page.store, "**small** report");
        let large = push_report(
            &mut page.store,
            &"**x** y\n".repeat(FORMAT_SOURCE_MAX / 8 + 1),
        );
        for id in [note, small, large] {
            page.item_rows(id, 40);
        }
        let kept = |page: &mut Page| {
            [note, small, large].map(|id| {
                let at = page.record_at(id).unwrap();
                page.records[at].index.is_some()
            })
        };
        page.set_formatted(true);
        assert_eq!(kept(&mut page), [true, false, true]);
        page.item_rows(small, 40);
        page.set_marks(Marks {
            console: true,
            surface: false,
            plain: true,
        });
        assert_eq!(kept(&mut page), [true, false, true]);
    }

    #[test]
    fn a_row_is_found_from_a_checkpoint_as_from_the_first_row() {
        let text = (0..120)
            .map(|i| match i % 4 {
                0 => format!("para{i} with *words* that wrap past the width\n\n"),
                1 => "```\n\n\n\n```\n\n".into(),
                2 => format!("- item{i}\n\n"),
                _ => "---\n\n".to_string(),
            })
            .collect::<String>()
            + "&NewLine;".repeat(300).as_str();
        let mut page = Page::new(Conversation::new(1 << 20, 4096), Words::new("hobi"));
        let id = push_report(&mut page.store, &text);
        for on in [false, true] {
            page.set_formatted(on);
            let rows = page.item_rows(id, 20);
            assert!(rows > 3 * CHECKPOINT_ROWS, "{rows}");
            let mut places = Vec::new();
            page.rows_from(id, 20, 0, &mut |_, _, place| {
                places.push(place);
                Flow::More
            });
            assert!(places.is_sorted());
            for place in (0..text.len() + 2)
                .step_by(61)
                .chain(places.iter().copied())
            {
                let last = places[places.partition_point(|&p| p <= place).max(1) - 1];
                let first = places.partition_point(|&p| p < last) as u32;
                assert_eq!(page.row_at(id, 20, place), first, "{on} {place}");
            }
        }
    }
}
