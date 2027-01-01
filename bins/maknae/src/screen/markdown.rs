//! A report's Markdown as a bounded layout of ranges of its stored text (#888):
//! every source byte is shown, or is markup whose meaning is shown, or the
//! report is not formatted at all.
use std::ops::Range;

use maknae_client::FixedText;
use pulldown_cmark::{
    Alignment, CodeBlockKind, Event, HeadingLevel, LinkType, Options, Parser, Tag, TagEnd,
};
use zeroize::Zeroizing;

use crate::screen::escape::{display_piece, DISPLAY_PIECE_MAX};
use crate::screen::tui::measure::{joins, measured, UNIT_BYTES};
use crate::screen::tui::MAX_COLS;

/// A longer report is shown as sent: with the markers each line may open, this bounds the parser's first pass.
pub(crate) const FORMAT_SOURCE_MAX: usize = 65_536;
/// The most columns a line's prefix takes.
pub(crate) const PREFIX_COLS_MAX: u16 = 24;
const OPTIONS: Options = Options::ENABLE_TABLES.union(Options::ENABLE_TASKLISTS);

/// What the terminal cannot show, so the source marks stay.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Marks {
    /// A bare console: no bold, italic or underline, and ASCII for the quote bar.
    pub console: bool,
    /// A surface colour behind code.
    pub surface: bool,
    /// No colour: bold would look like Maknae's own head row.
    pub plain: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum Tone {
    #[default]
    Text,
    Dim,
    Line,
    Code,
    Added,
    Removed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Face {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub code: bool,
    pub tone: Tone,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum What {
    /// Bytes of the report's stored text.
    Source(Range<u32>),
    /// `len` bytes of [`Layout::decoded`] from `at`, decoded from the `typed`
    /// bytes of the entity at byte `source` of the report's stored text.
    Decoded {
        at: u32,
        len: u8,
        source: u32,
        typed: u8,
    },
    Maknae(Word),
    /// Spaces.
    Pad(u16),
    /// A line across the text width.
    Rule,
}

/// A text Maknae writes into a report's layout.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Word {
    Bullet,
    Quote,
    ConsoleQuote,
    ImageOpen,
    ImageClose,
    AddressOpen,
    AddressClose,
    Space,
    /// One column of the rule under a table's header.
    TableRule,
}

impl Word {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Word::Bullet => "• ",
            Word::Quote => "▎ ",
            Word::ConsoleQuote => "| ",
            Word::ImageOpen => "[image: ",
            Word::ImageClose => "]",
            Word::AddressOpen => " <",
            Word::AddressClose => ">",
            Word::Space => " ",
            Word::TableRule => "─",
        }
    }
}

pub(crate) struct Piece {
    pub what: What,
    pub face: Face,
}

/// Which of a table's two forms a line belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Form {
    Aligned,
    Source,
}

pub(crate) struct Line {
    /// Where the source line it comes from starts; never decreases from line to line.
    pub at: u32,
    /// Drawn on the surface colour: a line of a code block.
    pub ground: bool,
    /// The table's columns and this line's form, for a table with both forms.
    pub table: Option<(u16, Form)>,
    /// `first`, `rest` and `text` as consecutive ranges of the layout's pieces.
    ends: [u32; 4],
}

const _: () = assert!(size_of::<Piece>() <= 20);
const _: () = assert!(size_of::<Line>() <= 36);

pub(crate) struct Layout {
    lines: Vec<Line>,
    pieces: Vec<Piece>,
    decoded: FixedText,
}

impl Layout {
    pub(crate) fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// The prefix of the line's first row.
    pub(crate) fn first(&self, line: &Line) -> &[Piece] {
        self.span(line, 0)
    }

    /// The prefix of the line's later rows, in the same columns.
    pub(crate) fn rest(&self, line: &Line) -> &[Piece] {
        self.span(line, 1)
    }

    pub(crate) fn text(&self, line: &Line) -> &[Piece] {
        self.span(line, 2)
    }

    fn span(&self, line: &Line, at: usize) -> &[Piece] {
        let (start, end) = (line.ends[at] as usize, line.ends[at + 1] as usize);
        self.pieces.get(start..end).unwrap_or_default()
    }

    pub(crate) fn prefix_cols(&self, line: &Line) -> u16 {
        self.first(line)
            .iter()
            .map(|piece| piece_cols(&piece.what))
            .sum()
    }

    pub(crate) fn decoded(&self, at: u32, len: u8) -> &str {
        let at = at as usize;
        self.decoded
            .as_str()
            .get(at..at + usize::from(len))
            .unwrap_or_default()
    }

    /// Whether the line is drawn at `width`: a table shows one of its forms.
    pub(crate) fn shows(&self, line: &Line, width: u16) -> bool {
        let Some((cols, form)) = line.table else {
            return true;
        };
        let fits = u32::from(self.prefix_cols(line)) + u32::from(cols) <= u32::from(width);
        match form {
            Form::Aligned => fits,
            Form::Source => !fits,
        }
    }

    /// The heap the layout holds.
    pub(crate) fn bytes(&self) -> usize {
        self.lines.capacity() * size_of::<Line>()
            + self.pieces.capacity() * size_of::<Piece>()
            + self.decoded.allocated()
    }
}

/// The columns a prefix piece takes: a prefix holds Maknae's words, padding
/// and an ordered list's ASCII marker.
fn piece_cols(what: &What) -> u16 {
    match what {
        What::Source(at) => (at.end - at.start) as u16,
        What::Decoded { len, .. } => u16::from(*len),
        What::Maknae(word) => word
            .text()
            .chars()
            .map(|c| crate::screen::wrap::cell_width(c) as u16)
            .sum(),
        What::Pad(n) => *n,
        What::Rule => 0,
    }
}

/// `source`'s layout, or `None` when it is shown as sent.
pub(crate) fn layout(source: &str, marks: Marks) -> Option<Layout> {
    if source.len() > FORMAT_SOURCE_MAX {
        return None;
    }
    build(source, marks, Limits::of(source.len())).map(|built| built.0)
}

/// The peaks a layout reaches, each against its bound.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
struct Cost {
    markers: usize,
    column: usize,
    events: usize,
    depth: usize,
    prefix: usize,
    layout: usize,
    text: usize,
}

#[cfg(test)]
impl Cost {
    fn note(&mut self, bound: Bound, used: usize) {
        let peak = match bound {
            Bound::Markers => &mut self.markers,
            Bound::Column => &mut self.column,
            Bound::Events => &mut self.events,
            Bound::Depth => &mut self.depth,
            Bound::Prefix => &mut self.prefix,
            Bound::Layout => &mut self.layout,
            Bound::Text => &mut self.text,
        };
        *peak = (*peak).max(used);
    }
}

/// `source`'s peaks, built without bounds.
#[cfg(test)]
fn cost(source: &str, marks: Marks) -> Option<Cost> {
    build(source, marks, Limits::NONE).map(|built| built.1.peak)
}

#[cfg(test)]
thread_local! {
    static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy)]
enum Bound {
    Markers,
    Column,
    Events,
    Depth,
    Prefix,
    Layout,
    Text,
}

/// The most heap a layout of `len` source bytes holds, its decoded entities included.
pub(crate) const fn layout_bytes_max(len: usize) -> usize {
    placed_bytes_max(len) + 8 * len
}

const fn placed_bytes_max(len: usize) -> usize {
    40 * len + 4096
}

/// The bounds a layout of `len` source bytes is built within.
struct Limits {
    markers: usize,
    column: usize,
    events: usize,
    depth: usize,
    prefix: usize,
    layout: usize,
    text: usize,
    /// The columns the aligned rows of every table take; a table past it has only its source form.
    aligned: usize,
}

impl Limits {
    fn of(len: usize) -> Limits {
        Limits {
            markers: 16,
            column: 64,
            events: 2 * len + 64,
            depth: 16,
            prefix: usize::from(PREFIX_COLS_MAX),
            layout: placed_bytes_max(len),
            text: 4 * len + 4096,
            aligned: 8 * len + 16_384,
        }
    }

    #[cfg(test)]
    const NONE: Limits = Limits {
        markers: usize::MAX,
        column: usize::MAX,
        events: usize::MAX,
        depth: usize::MAX,
        prefix: usize::MAX,
        layout: usize::MAX,
        text: usize::MAX,
        aligned: usize::MAX,
    };

    fn of_bound(&self, bound: Bound) -> usize {
        match bound {
            Bound::Markers => self.markers,
            Bound::Column => self.column,
            Bound::Events => self.events,
            Bound::Depth => self.depth,
            Bound::Prefix => self.prefix,
            Bound::Layout => self.layout,
            Bound::Text => self.text,
        }
    }
}

const DIM: Face = Face {
    bold: false,
    italic: false,
    underline: false,
    code: false,
    tone: Tone::Dim,
};
const RULE: Face = Face {
    tone: Tone::Line,
    ..DIM
};
const TEXT: Face = Face {
    tone: Tone::Text,
    ..DIM
};

/// Whether `line` is a thematic break of `-` or `*`, which opens no container.
fn is_rule(line: &[u8]) -> bool {
    let mark = line.first().copied();
    matches!(mark, Some(b'-' | b'*'))
        && line
            .iter()
            .all(|&b| Some(b) == mark || b == b' ' || b == b'\t')
        && line.iter().filter(|&&b| Some(b) == mark).count() >= 3
}

const WHITE: [char; 4] = [' ', '\t', '\r', '\n'];

fn is_white(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Where `text` lies in `source`, when it is a slice of it.
fn offset_in(source: &str, text: &str) -> Option<usize> {
    let (start, at) = (source.as_ptr() as usize, text.as_ptr() as usize);
    (at >= start && at + text.len() <= start + source.len()).then(|| at - start)
}

fn range(at: Range<usize>) -> Range<u32> {
    at.start as u32..at.end as u32
}

/// The columns of a text fed one character at a time, in the units [`Wrapper`](super::wrap::Wrapper) places.
struct Measure {
    open: Zeroizing<[u8; UNIT_BYTES + 4]>,
    len: usize,
    cols: u32,
}

impl Measure {
    fn new() -> Measure {
        Measure {
            open: Zeroizing::new([0; UNIT_BYTES + 4]),
            len: 0,
            cols: 0,
        }
    }

    fn feed(&mut self, c: char) {
        let len = self.len;
        let grown = len + c.encode_utf8(&mut self.open[len..]).len();
        if joins(unit_text(&self.open[..grown]), len) {
            self.len = grown;
            return;
        }
        self.close_unit();
        self.open.copy_within(len..grown, 0);
        self.len = grown - len;
    }

    fn feed_shown(&mut self, text: &str) {
        let mut buf = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
        for c in text.chars() {
            for shown in display_piece(c, &mut buf).chars() {
                self.feed(shown);
            }
        }
    }

    fn close_unit(&mut self) {
        if self.len > 0 {
            self.cols += u32::from(measured(unit_text(&self.open[..self.len])).cols);
        }
        self.len = 0;
    }

    fn finish(&mut self) -> u32 {
        self.close_unit();
        std::mem::take(&mut self.cols)
    }
}

fn unit_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

struct Open {
    kind: Kind,
    /// The layout's line count when it opened.
    lines: usize,
    /// A leaf or a link arrived inside it.
    content: bool,
}

enum Kind {
    Paragraph,
    /// `run` is the opening `#` run, consumed once the heading has content.
    Heading {
        run: Range<usize>,
    },
    Quote,
    List {
        ordered: bool,
    },
    Item {
        marker: Marker,
        placed: bool,
    },
    Emphasis {
        marks: [Range<usize>; 2],
    },
    Strong {
        marks: [Range<usize>; 2],
    },
    Code {
        fence: Option<u8>,
        diff: bool,
        tone: Tone,
    },
    Html,
    Link {
        tail: Tail,
        image: bool,
    },
    Table,
    TableHead,
    TableRow,
    TableCell,
}

#[derive(Clone)]
enum Marker {
    Bullet,
    Ordered(Range<usize>),
}

impl Marker {
    fn cols(&self) -> u16 {
        match self {
            Marker::Bullet => 2,
            Marker::Ordered(at) => at.len() as u16 + 1,
        }
    }
}

/// What a link shows after its text.
enum Tail {
    Auto,
    Inline {
        dest: Range<usize>,
        title: Option<Range<usize>>,
    },
    Reference {
        dest: Range<usize>,
    },
}

/// Where a gap inside a table lies, which says which of its bytes are markup.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Zone {
    Row,
    Cell,
    Trailing,
    Delimiter,
}

struct TableRow {
    at: Range<usize>,
    cells: Range<usize>,
}

struct Cell {
    pieces: Range<usize>,
    cols: u32,
}

struct Table {
    aligns: Vec<Alignment>,
    zone: Zone,
    closed: bool,
    source_only: bool,
    blank: Option<usize>,
    rows: Vec<TableRow>,
    cells: Vec<Cell>,
    pieces: Vec<Piece>,
    cell_start: usize,
    measure: Measure,
}

struct Build<'s> {
    src: &'s str,
    marks: Marks,
    limits: Limits,
    #[cfg(test)]
    peak: Cost,
    cursor: usize,
    events: usize,
    text: usize,
    open: Vec<Open>,
    lines: Vec<Line>,
    pieces: Vec<Piece>,
    decoded: FixedText,
    table: Option<Table>,
    /// The columns the aligned rows take so far.
    aligned: usize,
    /// The last line takes more pieces.
    line_open: bool,
    /// A line ending was passed since the last piece.
    broke: bool,
    /// An empty source line was passed since the last line began, inside this many open tags.
    blank: Option<usize>,
    /// Nothing but white space and quote markers on this source line so far.
    line_empty: bool,
    /// The quote markers taken on this source line, while only markers came before.
    quotes_seen: Option<usize>,
    /// Link events still to skip inside a link shown as typed.
    skip: usize,
    after_item: bool,
    shown: bool,
    last_at: u32,
}

fn build(src: &str, marks: Marks, limits: Limits) -> Option<(Layout, Build<'_>)> {
    let amps = src.bytes().filter(|&b| b == b'&').count();
    let mut build = Build {
        src,
        marks,
        limits,
        #[cfg(test)]
        peak: Cost::default(),
        cursor: 0,
        events: 0,
        text: 0,
        open: Vec::new(),
        lines: Vec::new(),
        pieces: Vec::new(),
        decoded: FixedText::with_capacity(8 * amps),
        table: None,
        aligned: 0,
        line_open: false,
        broke: false,
        blank: None,
        line_empty: true,
        quotes_seen: Some(0),
        skip: 0,
        after_item: false,
        shown: false,
        last_at: 0,
    };
    build.markers()?;
    #[cfg(test)]
    PARSES.with(|n| n.set(n.get() + 1));
    for (event, at) in Parser::new_ext(src, OPTIONS).into_offset_iter() {
        build.event(event, at)?;
    }
    build.gap(src.len(), false)?;
    if !build.shown && !src.bytes().all(is_white) {
        return None;
    }
    let mut lines = std::mem::take(&mut build.lines);
    let mut pieces = std::mem::take(&mut build.pieces);
    lines.shrink_to_fit();
    pieces.shrink_to_fit();
    let decoded = std::mem::replace(&mut build.decoded, FixedText::with_capacity(0));
    Some((
        Layout {
            lines,
            pieces,
            decoded,
        },
        build,
    ))
}

impl<'s> Build<'s> {
    fn within(&mut self, bound: Bound, used: usize) -> Option<()> {
        #[cfg(test)]
        self.peak.note(bound, used);
        (used <= self.limits.of_bound(bound)).then_some(())
    }

    /// Bounds the containers the parser's first pass walks on each line: a
    /// marker opens one, and indentation keeps it open on later lines.
    fn markers(&mut self) -> Option<()> {
        for line in self.src.as_bytes().split(|&b| b == b'\n' || b == b'\r') {
            let (mut col, mut count, mut rest) = (0, 0, line);
            while let Some((&b, tail)) = rest.split_first() {
                let after = match b {
                    b' ' => {
                        col += 1;
                        rest = tail;
                        continue;
                    }
                    b'\t' => {
                        col += 4 - col % 4;
                        rest = tail;
                        continue;
                    }
                    b'>' => tail,
                    b'-' | b'+' | b'*' if !is_rule(rest) => tail,
                    b'0'..=b'9' => {
                        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                        match rest[digits..].split_first() {
                            Some((b'.' | b')', after)) if digits <= 9 => after,
                            _ => break,
                        }
                    }
                    _ => break,
                };
                if b != b'>' && !matches!(after.first(), None | Some(b' ' | b'\t')) {
                    break;
                }
                count += 1;
                self.within(Bound::Markers, count)?;
                self.within(Bound::Column, col)?;
                col += rest.len() - after.len();
                rest = after;
            }
        }
        Some(())
    }

    fn within_layout(&mut self) -> Option<()> {
        let table = self.table.as_ref().map_or(0, |table| table.pieces.len());
        let used =
            self.lines.len() * size_of::<Line>() + (self.pieces.len() + table) * size_of::<Piece>();
        self.within(Bound::Layout, used)
    }

    fn keeps_emphasis(&self) -> bool {
        self.marks.console || self.marks.plain
    }

    fn event(&mut self, event: Event<'s>, at: Range<usize>) -> Option<()> {
        self.events += 1;
        self.within(Bound::Events, self.events)?;
        self.src.get(at.clone())?;
        if self.skip > 0 {
            if matches!(event, Event::Start(Tag::Link { .. } | Tag::Image { .. })) {
                self.skip += 1;
            } else if matches!(event, Event::End(TagEnd::Link | TagEnd::Image)) {
                self.skip -= 1;
            }
            return Some(());
        }
        let after_item = std::mem::take(&mut self.after_item);
        match event {
            Event::Start(tag) => self.start(tag, at, after_item),
            Event::End(tag) => self.end(tag, at),
            Event::Text(text) => {
                self.leaf(&at)?;
                self.text_leaf(&text, at.clone())?;
                self.after_leaf(at)
            }
            Event::Code(text) => {
                self.leaf(&at)?;
                self.code_span(&text, at.clone())?;
                self.after_leaf(at)
            }
            Event::Html(_) => {
                self.leaf(&at)?;
                self.typed_lines(at.clone(), self.dim_face(), false)?;
                self.after_leaf(at)
            }
            Event::InlineHtml(_) => {
                self.leaf(&at)?;
                self.typed(at.clone(), self.dim_face())?;
                self.after_leaf(at)
            }
            Event::SoftBreak => {
                self.leaf(&at)?;
                self.marked(at.clone(), false)?;
                self.push(What::Maknae(Word::Space), self.face(), at.start)?;
                self.after_leaf(at)?;
                self.broke = false;
                Some(())
            }
            Event::HardBreak => {
                self.leaf(&at)?;
                self.marked(at.clone(), true)?;
                self.line_open = false;
                self.after_leaf(at)
            }
            Event::Rule => {
                self.leaf(&at)?;
                self.line_open = false;
                self.push(What::Rule, RULE, at.start)?;
                self.line_open = false;
                self.after_leaf(at)
            }
            Event::TaskListMarker(_) => {
                self.leaf(&at)?;
                self.push(What::Source(range(at.clone())), self.dim_face(), at.start)?;
                self.push(What::Maknae(Word::Space), self.face(), at.start)?;
                self.after_leaf(at)
            }
            Event::InlineMath(_) | Event::DisplayMath(_) | Event::FootnoteReference(_) => None,
        }
    }

    fn start(&mut self, tag: Tag<'s>, at: Range<usize>, after_item: bool) -> Option<()> {
        match tag {
            Tag::Paragraph => {
                if !after_item {
                    self.block(at.start)?;
                }
                self.line_open = false;
                self.enter(Kind::Paragraph)
            }
            Tag::Heading { .. } => {
                self.block(at.start)?;
                let bytes = self.src.as_bytes();
                let hashes = bytes[at.clone()].iter().take_while(|&&b| b == b'#').count();
                let atx = (1..=6).contains(&hashes)
                    && bytes.get(at.start + hashes).is_none_or(|&b| is_white(b));
                let run = if self.keeps_emphasis() || !atx {
                    0..0
                } else {
                    at.start..at.start + hashes
                };
                self.enter(Kind::Heading { run })
            }
            Tag::BlockQuote(None) => {
                self.block(at.start)?;
                self.enter(Kind::Quote)
            }
            Tag::List(first) => {
                self.block(at.start)?;
                self.enter(Kind::List {
                    ordered: first.is_some(),
                })
            }
            Tag::Item => self.item(at),
            Tag::CodeBlock(CodeBlockKind::Fenced(info)) => self.fence(&info, at),
            Tag::CodeBlock(CodeBlockKind::Indented) => {
                self.block(at.start)?;
                self.enter(Kind::Code {
                    fence: None,
                    diff: false,
                    tone: Tone::Text,
                })
            }
            Tag::HtmlBlock => {
                self.block(at.start)?;
                self.enter(Kind::Html)
            }
            Tag::Emphasis => {
                let marks = self.delimiters(&at, 1)?;
                self.enter(Kind::Emphasis { marks })
            }
            Tag::Strong => {
                let marks = self.delimiters(&at, 2)?;
                self.enter(Kind::Strong { marks })
            }
            Tag::Link {
                link_type,
                dest_url,
                ..
            } => self.link(link_type, &dest_url, at, false),
            Tag::Image {
                link_type,
                dest_url,
                ..
            } => self.link(link_type, &dest_url, at, true),
            Tag::Table(aligns) => {
                self.block(at.start)?;
                self.table = Some(Table {
                    aligns,
                    zone: Zone::Row,
                    closed: false,
                    source_only: false,
                    blank: self.blank,
                    rows: Vec::new(),
                    cells: Vec::new(),
                    pieces: Vec::new(),
                    cell_start: 0,
                    measure: Measure::new(),
                });
                self.enter(Kind::Table)
            }
            Tag::TableHead => self.row(at, Kind::TableHead),
            Tag::TableRow => self.row(at, Kind::TableRow),
            Tag::TableCell => {
                self.gap(at.start, false)?;
                let table = self.table.as_mut()?;
                table.zone = Zone::Cell;
                table.cell_start = table.pieces.len();
                self.enter(Kind::TableCell)
            }
            Tag::BlockQuote(Some(_))
            | Tag::FootnoteDefinition(_)
            | Tag::DefinitionList
            | Tag::DefinitionListTitle
            | Tag::DefinitionListDefinition
            | Tag::Strikethrough
            | Tag::Superscript
            | Tag::Subscript
            | Tag::MetadataBlock(_) => None,
        }
    }

    fn row(&mut self, at: Range<usize>, kind: Kind) -> Option<()> {
        self.gap(at.start, false)?;
        let at = at.start..at.start + self.src[at].trim_end_matches(WHITE).len();
        let table = self.table.as_mut()?;
        table.zone = Zone::Row;
        let cells = table.cells.len();
        table.rows.push(TableRow {
            at,
            cells: cells..cells,
        });
        self.enter(kind)
    }

    fn row_end(&mut self, at: Range<usize>, after: Zone) -> Option<()> {
        let table = self.table.as_mut()?;
        table.zone = Zone::Trailing;
        table.closed = false;
        self.gap(at.end, false)?;
        self.table.as_mut()?.zone = after;
        self.leave()
    }

    fn end(&mut self, tag: TagEnd, at: Range<usize>) -> Option<()> {
        match tag {
            TagEnd::Paragraph | TagEnd::HtmlBlock => {
                self.gap(at.end, false)?;
                self.line_open = false;
                self.leave()
            }
            TagEnd::Heading(level) => {
                let (content, atx) = match self.open.last() {
                    Some(Open {
                        kind: Kind::Heading { run },
                        content,
                        ..
                    }) => (*content, !run.is_empty()),
                    _ => return None,
                };
                if content && !self.keeps_emphasis() {
                    let closing = if atx {
                        b'#'
                    } else if level == HeadingLevel::H1 {
                        b'='
                    } else {
                        b'-'
                    };
                    self.closing_run(at.end, closing, 1)?;
                }
                self.gap(at.end, false)?;
                self.line_open = false;
                self.leave()
            }
            TagEnd::BlockQuote(_) | TagEnd::Item | TagEnd::List(_) => {
                self.gap(at.end, false)?;
                self.container_end(at.start, false)?;
                self.leave()
            }
            TagEnd::CodeBlock => {
                self.container_end(at.start, true)?;
                if let Some(Kind::Code {
                    fence: Some(fence), ..
                }) = self.open.last().map(|open| &open.kind)
                {
                    let fence = *fence;
                    if self.marks.surface {
                        self.closing_run(at.end, fence, 3)?;
                    }
                }
                self.gap(at.end, false)?;
                self.line_open = false;
                self.leave()
            }
            TagEnd::Emphasis | TagEnd::Strong => {
                if self.keeps_emphasis() {
                    let width = if tag == TagEnd::Strong { 2 } else { 1 };
                    self.kept(at.end.checked_sub(width)?..at.end)?;
                }
                self.gap(at.end, false)?;
                self.leave()
            }
            TagEnd::Link | TagEnd::Image => self.link_end(at),
            TagEnd::TableCell => {
                self.gap(at.end, false)?;
                let table = self.table.as_mut()?;
                let cols = table.measure.finish();
                let cell = Cell {
                    pieces: table.cell_start..table.pieces.len(),
                    cols,
                };
                table.cells.push(cell);
                table.rows.last_mut()?.cells.end = table.cells.len();
                table.zone = Zone::Row;
                self.leave()
            }
            TagEnd::TableHead => self.row_end(at, Zone::Delimiter),
            TagEnd::TableRow => self.row_end(at, Zone::Row),
            TagEnd::Table => {
                self.gap(at.end, false)?;
                self.leave()?;
                self.table_end(at)
            }
            TagEnd::FootnoteDefinition
            | TagEnd::DefinitionList
            | TagEnd::DefinitionListTitle
            | TagEnd::DefinitionListDefinition
            | TagEnd::Strikethrough
            | TagEnd::Superscript
            | TagEnd::Subscript
            | TagEnd::MetadataBlock(_) => None,
        }
    }

    fn enter(&mut self, kind: Kind) -> Option<()> {
        self.within(Bound::Depth, self.open.len() + 1)?;
        self.open.push(Open {
            kind,
            lines: self.lines.len(),
            content: false,
        });
        Some(())
    }

    fn leave(&mut self) -> Option<()> {
        self.close().map(drop)
    }

    fn close(&mut self) -> Option<Open> {
        let open = self.open.pop()?;
        self.blank = self.blank.map(|depth| depth.min(self.open.len()));
        Some(open)
    }

    /// Flushes the gap before a block that starts at `at`; its text starts a line.
    fn block(&mut self, at: usize) -> Option<()> {
        self.gap(at, false)?;
        self.line_open = false;
        Some(())
    }

    /// A container that holds no line gets one empty line under its prefix.
    fn container_end(&mut self, at: usize, ground: bool) -> Option<()> {
        if self
            .open
            .last()
            .is_some_and(|open| open.lines == self.lines.len())
        {
            self.begin_line(at, ground, None)?;
        }
        self.line_open = false;
        Some(())
    }

    /// Consumes a run of `mark` closing the text before `end`, when it is past the cursor.
    fn closing_run(&mut self, end: usize, mark: u8, least: usize) -> Option<()> {
        let bytes = self.src.as_bytes();
        let trimmed = bytes[..end]
            .iter()
            .rposition(|&b| !is_white(b))
            .map_or(0, |p| p + 1);
        let run = bytes[..trimmed]
            .iter()
            .rev()
            .take_while(|&&b| b == mark)
            .count();
        let start = trimmed - run;
        if run >= least && start >= self.cursor {
            self.gap(start, false)?;
            self.take(trimmed)?;
        }
        Some(())
    }

    /// The marks of an emphasis at `at`, consumed; a kept opening mark is shown here.
    fn delimiters(&mut self, at: &Range<usize>, width: usize) -> Option<[Range<usize>; 2]> {
        let bytes = self.src.as_bytes();
        let marks = [
            at.start..at.start + width,
            at.end.checked_sub(width)?..at.end,
        ];
        (at.len() > 2 * width
            && marks
                .iter()
                .all(|mark| bytes[mark.clone()].iter().all(|&b| b == b'*' || b == b'_')))
        .then_some(())?;
        if !self.keeps_emphasis() {
            return Some(marks);
        }
        self.kept(marks[0].clone())?;
        Some([0..0, 0..0])
    }

    /// Shows a mark a kept emphasis keeps, as typed and dim.
    fn kept(&mut self, mark: Range<usize>) -> Option<()> {
        self.gap(mark.start, false)?;
        self.push(What::Source(range(mark.clone())), DIM, mark.start)?;
        self.take(mark.end)
    }

    fn item(&mut self, at: Range<usize>) -> Option<()> {
        self.block(at.start)?;
        let bytes = self.src.as_bytes();
        let off = at.start
            + bytes[at.clone()]
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t' | b'>'))
                .count();
        let ordered = match self.open.last().map(|open| &open.kind) {
            Some(Kind::List { ordered }) => *ordered,
            _ => return None,
        };
        let marker = if ordered {
            let digits = bytes[off..at.end]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let delimiter = bytes.get(off + digits);
            matches!(delimiter, Some(b'.' | b')'))
                .then(|| Marker::Ordered(off..off + digits + 1))?
        } else {
            matches!(bytes.get(off), Some(b'-' | b'+' | b'*')).then_some(Marker::Bullet)?
        };
        let end = match &marker {
            Marker::Bullet => off + 1,
            Marker::Ordered(at) => at.end,
        };
        self.gap(off, false)?;
        self.take(end)?;
        self.after_item = true;
        self.enter(Kind::Item {
            marker,
            placed: false,
        })
    }

    fn fence(&mut self, info: &str, at: Range<usize>) -> Option<()> {
        self.block(at.start)?;
        let bytes = self.src.as_bytes();
        let fence = *bytes.get(at.start).filter(|&&b| b == b'`' || b == b'~')?;
        let run = at.start
            + bytes[at.clone()]
                .iter()
                .take_while(|&&b| b == fence)
                .count();
        let line_end = at.start
            + bytes[at.clone()]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .unwrap_or(at.len());
        let typed_end = at.start
            + bytes[at.start..line_end]
                .iter()
                .rposition(|&b| !is_white(b))?
            + 1;
        let diff = info.split_ascii_whitespace().next() == Some("diff");
        match offset_in(self.src, info) {
            Some(a) if self.marks.surface && !info.is_empty() => {
                self.take(run)?;
                self.gap(a, false)?;
                self.push(What::Source(range(a..a + info.len())), DIM, a)?;
                self.take(a + info.len())?;
            }
            _ if self.marks.surface && info.is_empty() => self.take(run)?,
            _ => {
                self.push(What::Source(range(at.start..typed_end)), DIM, at.start)?;
                self.take(typed_end)?;
            }
        }
        self.gap(line_end, false)?;
        self.line_open = false;
        self.enter(Kind::Code {
            fence: Some(fence),
            diff,
            tone: Tone::Text,
        })
    }

    fn link(
        &mut self,
        link_type: LinkType,
        dest: &str,
        at: Range<usize>,
        image: bool,
    ) -> Option<()> {
        for open in &mut self.open {
            open.content = true;
        }
        self.gap(at.start, false)?;
        let bytes = self.src.as_bytes();
        let tail = match link_type {
            LinkType::Autolink | LinkType::Email => {
                (bytes.get(at.end.checked_sub(1)?) == Some(&b'>')).then_some(Tail::Auto)?
            }
            LinkType::Inline => match self.inline_tail(dest, &at) {
                Some(tail) => tail,
                None => return self.whole(at),
            },
            LinkType::Reference | LinkType::Collapsed | LinkType::Shortcut => {
                match offset_in(self.src, dest).filter(|_| !dest.is_empty()) {
                    Some(a) => Tail::Reference {
                        dest: a..a + dest.len(),
                    },
                    None => return self.whole(at),
                }
            }
            LinkType::ReferenceUnknown
            | LinkType::CollapsedUnknown
            | LinkType::ShortcutUnknown
            | LinkType::WikiLink { .. } => return None,
        };
        let opening: &[u8] = match (&tail, image) {
            (Tail::Auto, _) => b"<",
            (_, true) => b"![",
            (_, false) => b"[",
        };
        bytes[at.start..].starts_with(opening).then_some(())?;
        self.take(at.start + opening.len())?;
        self.enter(Kind::Link { tail, image })?;
        if image {
            self.push(What::Maknae(Word::ImageOpen), DIM, at.start)?;
        }
        Some(())
    }

    /// An inline link's destination, and what its tail holds after it, which is
    /// shown as typed.
    fn inline_tail(&self, dest: &str, at: &Range<usize>) -> Option<Tail> {
        let bytes = self.src.as_bytes();
        let a = offset_in(self.src, dest).filter(|_| !dest.is_empty())?;
        let end = a + dest.len();
        let close = at.end.checked_sub(1).filter(|&c| bytes[c] == b')')?;
        let after = end + usize::from(bytes.get(end) == Some(&b'>'));
        let title = self.src.get(after..close)?.trim_matches(WHITE);
        let title = offset_in(self.src, title)
            .filter(|_| !title.is_empty())
            .map(|start| start..start + title.len());
        Some(Tail::Inline {
            dest: a..end,
            title,
        })
    }

    /// Shows a link as typed and skips its events.
    fn whole(&mut self, at: Range<usize>) -> Option<()> {
        self.typed(at.clone(), self.dim_face())?;
        self.take(at.end)?;
        self.skip = 1;
        Some(())
    }

    fn link_end(&mut self, at: Range<usize>) -> Option<()> {
        let Some(Open {
            kind: Kind::Link { tail, image },
            ..
        }) = self.close()
        else {
            return None;
        };
        match tail {
            Tail::Auto => {
                self.gap(at.end.checked_sub(1)?, false)?;
            }
            Tail::Inline { dest, title } => {
                let bracket = self.label_end(at.end, image)?;
                let bytes = self.src.as_bytes();
                let pointy = dest.start.checked_sub(1).and_then(|p| bytes.get(p)) == Some(&b'<');
                let opening = self
                    .src
                    .get(bracket + 1..dest.start - usize::from(pointy))?;
                matches!(opening.strip_prefix('('), Some(white) if white.bytes().all(is_white))
                    .then_some(())?;
                self.address(dest, bracket)?;
                if let Some(title) = title {
                    self.push(What::Maknae(Word::Space), DIM, bracket)?;
                    self.typed(title, DIM)?;
                }
            }
            Tail::Reference { dest } => {
                let bracket = self.label_end(at.end, image)?;
                self.typed(bracket + 1..at.end, DIM)?;
                self.address(dest, bracket)?;
            }
        }
        self.take(at.end)
    }

    fn label_end(&mut self, end: usize, image: bool) -> Option<usize> {
        let text = self.src.as_bytes().get(self.cursor..end)?;
        let bracket = self.cursor + text.iter().position(|&b| b == b']')?;
        self.gap(bracket, false)?;
        if image {
            self.push(What::Maknae(Word::ImageClose), DIM, bracket)?;
        }
        Some(bracket)
    }

    fn address(&mut self, dest: Range<usize>, at: usize) -> Option<()> {
        self.push(What::Maknae(Word::AddressOpen), DIM, at)?;
        self.push(What::Source(range(dest)), DIM, at)?;
        self.push(What::Maknae(Word::AddressClose), DIM, at)
    }

    fn table_end(&mut self, at: Range<usize>) -> Option<()> {
        let mut table = self.table.take()?;
        let columns = table.aligns.len();
        let mut widths = vec![0_u32; columns];
        for row in &table.rows {
            table.source_only |= row.cells.len() > columns;
            for (width, cell) in widths.iter_mut().zip(&table.cells[row.cells.clone()]) {
                *width = (*width).max(cell.cols);
            }
        }
        let cols = widths.iter().sum::<u32>() + 2 * (columns as u32).saturating_sub(1);
        table.source_only |= cols > u32::from(MAX_COLS);
        let lines = self.table_lines(&table, at.end)?;
        let aligned = self.aligned + cols as usize * lines.len();
        table.source_only |= aligned > self.limits.aligned;
        if !table.source_only {
            for row in &table.rows {
                let mut measure = Measure::new();
                for piece in self.aligned(&table, row, &widths) {
                    self.feed_piece(&mut measure, &piece.what);
                }
                table.source_only |= measure.finish() != cols;
            }
            self.aligned = aligned;
        }
        self.blank = table.blank;
        self.blank_line(at.start)?;
        let form = |form| (!table.source_only).then_some((cols as u16, form));
        for (k, line) in lines.iter().enumerate() {
            let placed = k > 0;
            if !table.source_only {
                self.new_line(
                    line.start,
                    false,
                    form(Form::Aligned),
                    !placed,
                    self.open.len(),
                )?;
                if k == 1 {
                    for _ in 0..cols {
                        self.add(What::Maknae(Word::TableRule), RULE, false)?;
                    }
                } else {
                    let row = &table.rows[k.saturating_sub(1)];
                    for piece in self.aligned(&table, row, &widths) {
                        self.add(piece.what, piece.face, false)?;
                    }
                }
            }
            self.new_line(
                line.start,
                false,
                form(Form::Source),
                !placed,
                self.open.len(),
            )?;
            self.add(What::Source(range(line.clone())), self.face(), true)?;
            self.place_items();
        }
        self.line_open = false;
        self.blank = None;
        Some(())
    }

    /// The source lines of a table ending at `end`: each row where the parser
    /// places it, and the delimiter row between the head and the next row,
    /// past its container's markers.
    fn table_lines(&self, table: &Table, end: usize) -> Option<Vec<Range<usize>>> {
        let (head, rows) = table.rows.split_first()?;
        let next = rows.first().map_or(end, |row| row.at.start);
        let mut start = head.at.end;
        let mut delimiter = Vec::new();
        for line in self.src.get(start..next)?.split_inclusive(['\n', '\r']) {
            let body = line
                .trim_start_matches([' ', '\t', '>'])
                .trim_end_matches(WHITE);
            let from = start + line.len() - line.trim_start_matches([' ', '\t', '>']).len();
            if !body.is_empty() {
                delimiter.push(from..from + body.len());
            }
            start += line.len();
        }
        (delimiter.len() == 1).then_some(())?;
        let rows = rows.iter().map(|row| row.at.clone());
        Some(
            [head.at.clone()]
                .into_iter()
                .chain(delimiter)
                .chain(rows)
                .collect(),
        )
    }

    /// The pieces of an aligned row: each cell padded to its column, two spaces between.
    fn aligned(&self, table: &Table, row: &TableRow, widths: &[u32]) -> Vec<Piece> {
        let mut out = Vec::new();
        let mut pad = 0_u32;
        let cells = &table.cells[row.cells.clone()];
        for (i, (width, align)) in widths.iter().zip(&table.aligns).enumerate() {
            let cell = cells.get(i);
            let spare = width - cell.map_or(0, |cell| cell.cols);
            let before = match align {
                Alignment::Right => spare,
                Alignment::Center => spare / 2,
                Alignment::None | Alignment::Left => 0,
            };
            pad += before;
            for piece in cell.map_or(&[][..], |cell| &table.pieces[cell.pieces.clone()]) {
                if pad > 0 {
                    out.push(Piece {
                        what: What::Pad(pad as u16),
                        face: TEXT,
                    });
                    pad = 0;
                }
                out.push(Piece {
                    what: piece.what.clone(),
                    face: piece.face,
                });
            }
            pad += spare - before + if i + 1 < widths.len() { 2 } else { 0 };
        }
        if pad > 0 {
            out.push(Piece {
                what: What::Pad(pad as u16),
                face: TEXT,
            });
        }
        out
    }

    fn feed_piece(&self, measure: &mut Measure, what: &What) {
        match what {
            What::Source(at) => measure.feed_shown(&self.src[at.start as usize..at.end as usize]),
            What::Decoded { at, len, .. } => {
                let at = *at as usize;
                measure.feed_shown(&self.decoded.as_str()[at..at + usize::from(*len)])
            }
            What::Maknae(word) => measure.feed_shown(word.text()),
            What::Pad(n) => {
                for _ in 0..*n {
                    measure.feed(' ');
                }
            }
            What::Rule => {}
        }
    }

    fn leaf(&mut self, at: &Range<usize>) -> Option<()> {
        if at.start < self.cursor {
            return None;
        }
        for open in &mut self.open {
            open.content = true;
        }
        self.gap(at.start, true)
    }

    fn after_leaf(&mut self, at: Range<usize>) -> Option<()> {
        self.cursor = self.cursor.max(at.end);
        match self.src.as_bytes()[at].last() {
            Some(b'\n' | b'\r') => {
                self.line_empty = true;
                self.quotes_seen = Some(0);
                self.broke = true;
            }
            Some(_) => {
                self.line_empty = false;
                self.quotes_seen = None;
            }
            None => {}
        }
        Some(())
    }

    /// Moves the cursor past markup a rule has accounted for.
    fn take(&mut self, to: usize) -> Option<()> {
        (to >= self.cursor).then_some(())?;
        self.cursor = to;
        self.line_empty = false;
        Some(())
    }

    /// A text the parser sends as a slice of the source has exactly its range.
    fn text_leaf(&mut self, text: &str, at: Range<usize>) -> Option<()> {
        let code = matches!(
            self.open.last().map(|open| &open.kind),
            Some(Kind::Code { .. })
        );
        let face = if code { TEXT } else { self.face() };
        if offset_in(self.src, text).is_none() {
            if at.is_empty() && text.bytes().all(|b| b == b' ') {
                if code && !self.joins_line() {
                    self.code_line(at.start, None)?;
                }
                return self.push(What::Pad(u16::try_from(text.len()).ok()?), face, at.start);
            }
            if let Some(end) = self.entity(&at) {
                if text.contains(['\n', '\r']) {
                    self.push(What::Maknae(Word::Space), face, at.start)?;
                } else {
                    let start = self.decoded.len();
                    self.decoded.push_str(text).ok()?;
                    let decoded = What::Decoded {
                        at: start as u32,
                        len: u8::try_from(text.len()).ok()?,
                        source: at.start as u32,
                        typed: u8::try_from(end - at.start).ok()?,
                    };
                    self.push(decoded, face, at.start)?;
                }
                return self.marked(end..at.end, false);
            }
        }
        if code {
            self.typed_lines(at, face, true)
        } else {
            self.typed(at, face)
        }
    }

    /// Where the entity `&…;` at the start of `at` ends.
    fn entity(&self, at: &Range<usize>) -> Option<usize> {
        let typed = &self.src[at.clone()];
        let semi = typed.find(';')?;
        let name = typed.get(1..semi)?;
        (typed.starts_with('&')
            && !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'#'))
        .then_some(at.start + semi + 1)
    }

    fn code_span(&mut self, text: &str, at: Range<usize>) -> Option<()> {
        let face = Face {
            code: true,
            tone: Tone::Code,
            ..self.face()
        };
        let marks = |span: Option<&str>| {
            span.is_some_and(|span| span.bytes().all(|b| b == b'`' || b == b' '))
        };
        match offset_in(self.src, text).map(|a| a..a + text.len()) {
            Some(inner)
                if marks(self.src.get(at.start..inner.start))
                    && marks(self.src.get(inner.end..at.end)) =>
            {
                if !self.marks.surface {
                    self.push(What::Source(range(at.start..inner.start)), DIM, at.start)?;
                }
                self.push(What::Source(range(inner.clone())), face, inner.start)?;
                if !self.marks.surface {
                    self.push(What::Source(range(inner.end..at.end)), DIM, inner.end)?;
                }
                Some(())
            }
            _ => self.typed(at, face),
        }
    }

    /// Shows `at` as typed, each line ending a space.
    fn typed(&mut self, at: Range<usize>, face: Face) -> Option<()> {
        let mut first = true;
        for (line, _) in self.source_lines(at) {
            if !first {
                self.push(What::Maknae(Word::Space), face, line.start)?;
            }
            first = false;
            if !line.is_empty() {
                self.push(What::Source(range(line.clone())), face, line.start)?;
            }
        }
        Some(())
    }

    /// Shows `at` as typed, a line ending ending the line; `code` lines are on the surface.
    fn typed_lines(&mut self, at: Range<usize>, face: Face, code: bool) -> Option<()> {
        for (line, ends) in self.source_lines(at) {
            let first = self.src.as_bytes().get(line.start).copied();
            if !line.is_empty() {
                if !self.joins_line() && code {
                    self.code_line(line.start, first)?;
                }
                let face = match self.open.last().map(|open| &open.kind) {
                    Some(Kind::Code { tone, .. }) => Face {
                        tone: *tone,
                        ..face
                    },
                    _ => face,
                };
                self.push(What::Source(range(line.clone())), face, line.start)?;
            } else if !code && !self.line_open {
                self.blank = Some(self.open.len());
            }
            if ends {
                if !self.joins_line() && code {
                    self.code_line(line.start, first)?;
                }
                self.line_open = false;
            }
        }
        Some(())
    }

    /// Begins a line of a code block; a diff's tone follows its first character.
    fn code_line(&mut self, at: usize, first: Option<u8>) -> Option<()> {
        if let Some(Open {
            kind: Kind::Code { diff, tone, .. },
            ..
        }) = self.open.last_mut()
        {
            *tone = match (*diff, first) {
                (true, Some(b'+')) => Tone::Added,
                (true, Some(b'-')) => Tone::Removed,
                _ => Tone::Text,
            };
        }
        self.begin_line(at, true, None)
    }

    /// The lines of `at` and whether each ends with a line ending; a CR before an LF is white space.
    fn source_lines(&self, at: Range<usize>) -> Vec<(Range<usize>, bool)> {
        let bytes = self.src.as_bytes();
        let mut lines = Vec::new();
        let mut start = at.start;
        for i in at.clone() {
            let crlf = bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n');
            if crlf {
                lines.push((start..i, false));
                start = i + 1;
            } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                lines.push((start..i, true));
                start = i + 1;
            }
        }
        lines.push((start..at.end, false));
        lines.retain(|(line, ends)| *ends || !line.is_empty());
        lines
    }

    /// Shows what `at` holds but white space and, with `backslash`, a backslash,
    /// as one piece: the parser ends the range at its line ending.
    fn marked(&mut self, at: Range<usize>, backslash: bool) -> Option<()> {
        let bytes = self.src.as_bytes();
        let shown = |i: &usize| !is_white(bytes[*i]) && !(backslash && bytes[*i] == b'\\');
        let first = at.clone().find(shown);
        let last = at.rev().find(shown);
        match first.zip(last) {
            Some((first, last)) => {
                self.push(What::Source(range(first..last + 1)), self.face(), first)
            }
            None => Some(()),
        }
    }

    fn quote_depth(&self) -> usize {
        self.open
            .iter()
            .filter(|open| matches!(open.kind, Kind::Quote))
            .count()
    }

    /// Takes the gap from the cursor to `to` apart by structure; `leaf` when an event starts at `to`.
    fn gap(&mut self, to: usize, leaf: bool) -> Option<()> {
        let from = self.cursor;
        if to <= from {
            return Some(());
        }
        let src = self.src;
        let bytes = src.as_bytes();
        let escape = leaf && bytes[to - 1] == b'\\';
        let mut run: Option<Range<usize>> = None;
        for (i, c) in src.get(from..to)?.char_indices() {
            let i = from + i;
            let b = bytes[i];
            let ending = b == b'\n' || (b == b'\r' && bytes.get(i + 1) != Some(&b'\n'));
            if ending {
                if let Some(shown) = run.take() {
                    self.show_gap(shown, from..to)?;
                }
                self.line_ending();
                continue;
            }
            if is_white(b) {
                continue;
            }
            let quotes = self.quote_depth();
            if b == b'>' && self.quotes_seen.is_some_and(|seen| seen < quotes) {
                self.quotes_seen = self.quotes_seen.map(|seen| seen + 1);
                if let Some(shown) = run.take() {
                    self.show_gap(shown, from..to)?;
                }
                continue;
            }
            self.line_empty = false;
            self.quotes_seen = None;
            if (escape && i == to - 1) || self.consumes(i) {
                if let Some(shown) = run.take() {
                    self.show_gap(shown, from..to)?;
                }
                continue;
            }
            run = Some(run.map_or(i..i + c.len_utf8(), |shown| shown.start..i + c.len_utf8()));
        }
        if let Some(shown) = run {
            self.show_gap(shown, from..to)?;
        }
        self.cursor = to;
        Some(())
    }

    /// Whether byte `i` of a gap is markup a rule consumes.
    fn consumes(&mut self, i: usize) -> bool {
        let b = self.src.as_bytes()[i];
        if let Some(table) = &mut self.table {
            let taken = match table.zone {
                Zone::Row => b == b'|',
                Zone::Delimiter => matches!(b, b'|' | b'-' | b':'),
                Zone::Trailing => b == b'|' && !std::mem::replace(&mut table.closed, true),
                Zone::Cell => false,
            };
            if taken {
                return true;
            }
        }
        self.open.iter().any(|open| match &open.kind {
            Kind::Heading { run } => open.content && run.contains(&i),
            Kind::Emphasis { marks } | Kind::Strong { marks } => {
                marks.iter().any(|mark| mark.contains(&i))
            }
            Kind::Paragraph
            | Kind::Quote
            | Kind::List { .. }
            | Kind::Item { .. }
            | Kind::Code { .. }
            | Kind::Html
            | Kind::Link { .. }
            | Kind::Table
            | Kind::TableHead
            | Kind::TableRow
            | Kind::TableCell => false,
        })
    }

    fn line_ending(&mut self) {
        if self.line_empty {
            let depth = self.open.len();
            self.blank = Some(self.blank.map_or(depth, |blank| blank.min(depth)));
        }
        self.line_empty = true;
        self.quotes_seen = Some(0);
        self.broke = true;
    }

    /// Shows `shown`, a run of a gap, as typed and dim.
    fn show_gap(&mut self, shown: Range<usize>, gap: Range<usize>) -> Option<()> {
        if let Some(table) = &mut self.table {
            table.source_only = true;
            return Some(());
        }
        let joins = self.joins_line();
        let bytes = self.src.as_bytes();
        let inline = joins
            || self.open.last().is_some_and(|open| {
                !matches!(
                    open.kind,
                    Kind::Quote | Kind::List { .. } | Kind::Item { .. }
                )
            });
        let shown = if inline {
            let horizontal = |b: &u8| *b == b' ' || *b == b'\t';
            let before = bytes[gap.start..shown.start]
                .iter()
                .rev()
                .take_while(|b| joins && horizontal(b))
                .count();
            let after = bytes[shown.end..gap.end]
                .iter()
                .take_while(|b| horizontal(b))
                .count();
            shown.start - before..shown.end + after
        } else {
            self.line_open = false;
            shown
        };
        self.push(What::Source(range(shown.clone())), DIM, shown.start)
    }

    fn face(&self) -> Face {
        let mut face = TEXT;
        for open in &self.open {
            match &open.kind {
                Kind::Heading { .. } | Kind::Strong { .. } | Kind::TableHead => {
                    face.bold = !self.marks.plain
                }
                Kind::Emphasis { .. } => face.italic = true,
                Kind::Link { image: false, .. } => face.underline = true,
                Kind::Link { image: true, .. } | Kind::Quote => face.tone = Tone::Dim,
                Kind::Paragraph
                | Kind::List { .. }
                | Kind::Item { .. }
                | Kind::Code { .. }
                | Kind::Html
                | Kind::Table
                | Kind::TableRow
                | Kind::TableCell => {}
            }
        }
        face
    }

    fn dim_face(&self) -> Face {
        Face {
            tone: Tone::Dim,
            ..self.face()
        }
    }

    fn push(&mut self, what: What, face: Face, at: usize) -> Option<()> {
        if let Some(table) = &mut self.table {
            if table.zone == Zone::Cell {
                let shown = match &what {
                    What::Source(span) => Some(&self.src[span.start as usize..span.end as usize]),
                    What::Decoded { at, len, .. } => {
                        let at = *at as usize;
                        Some(&self.decoded.as_str()[at..at + usize::from(*len)])
                    }
                    What::Maknae(word) => {
                        table.measure.feed_shown(word.text());
                        None
                    }
                    What::Pad(n) => {
                        for _ in 0..*n {
                            table.measure.feed(' ');
                        }
                        None
                    }
                    What::Rule => None,
                };
                if let Some(text) = shown {
                    table.source_only |= text.contains(['\t', '\n', '\r']);
                    table.measure.feed_shown(text);
                    self.text += text.len();
                }
                table.pieces.push(Piece { what, face });
                self.within(Bound::Text, self.text)?;
                return self.within_layout();
            }
            table.source_only = true;
            return Some(());
        }
        if !self.joins_line() {
            self.begin_line(at, false, None)?;
        }
        self.add(what, face, true)?;
        self.broke = false;
        Some(())
    }

    /// Whether the last line takes the next piece: no line ending passed since its last piece.
    fn joins_line(&mut self) -> bool {
        if self.broke {
            self.line_open = false;
        }
        self.line_open
    }

    /// Adds a piece to the last line's text; `counted` when its text is not counted yet.
    fn add(&mut self, what: What, face: Face, counted: bool) -> Option<()> {
        self.add_piece(what, face, counted)?;
        let end = self.pieces.len() as u32;
        if let Some(line) = self.lines.last_mut() {
            line.ends[3] = end;
        }
        Some(())
    }

    fn add_piece(&mut self, what: What, face: Face, counted: bool) -> Option<()> {
        let shown = match &what {
            What::Source(span) => Some(span.len()),
            What::Decoded { len, .. } => Some(usize::from(*len)),
            What::Maknae(_) | What::Pad(_) | What::Rule => None,
        };
        if let Some(bytes) = shown {
            self.shown = true;
            if counted {
                self.text += bytes;
                self.within(Bound::Text, self.text)?;
            }
        }
        self.pieces.push(Piece { what, face });
        self.within_layout()
    }

    fn begin_line(&mut self, at: usize, ground: bool, table: Option<(u16, Form)>) -> Option<()> {
        self.blank_line(at)?;
        self.new_line(at, ground, table, true, self.open.len())?;
        self.place_items();
        self.line_open = true;
        self.broke = false;
        Some(())
    }

    /// One empty line for the empty source lines before the line at `at`.
    fn blank_line(&mut self, at: usize) -> Option<()> {
        match self.blank.filter(|_| !self.lines.is_empty()) {
            Some(depth) => self.new_line(at, false, None, false, depth),
            None => Some(()),
        }
    }

    /// Pushes a line under the prefix of the outer `depth` open tags, whose first
    /// row shows the markers of unplaced items when `markers`.
    fn new_line(
        &mut self,
        at: usize,
        ground: bool,
        table: Option<(u16, Form)>,
        markers: bool,
        depth: usize,
    ) -> Option<()> {
        self.blank = None;
        let start = self.pieces.len() as u32;
        let cols = self.prefix(markers, depth)?;
        let first = self.pieces.len() as u32;
        self.prefix(false, depth)?;
        let rest = self.pieces.len() as u32;
        self.within(Bound::Prefix, usize::from(cols))?;
        let at = self.line_at(at);
        self.lines.push(Line {
            at,
            ground,
            table,
            ends: [start, first, rest, rest],
        });
        self.line_open = false;
        self.within_layout()
    }

    fn prefix(&mut self, markers: bool, depth: usize) -> Option<u16> {
        let mut cols = 0_u16;
        for i in 0..depth.min(self.open.len()) {
            let (what, face) = match &self.open[i].kind {
                Kind::Quote => {
                    let word = if self.marks.console {
                        Word::ConsoleQuote
                    } else {
                        Word::Quote
                    };
                    (What::Maknae(word), RULE)
                }
                Kind::Item { marker, placed } if markers && !placed => match marker {
                    Marker::Bullet => (What::Maknae(Word::Bullet), TEXT),
                    Marker::Ordered(at) => {
                        let at = at.clone();
                        self.add_piece(What::Source(range(at.clone())), TEXT, true)?;
                        cols = cols.saturating_add(at.len() as u16);
                        (What::Maknae(Word::Space), TEXT)
                    }
                },
                Kind::Item { marker, .. } => (What::Pad(marker.cols()), TEXT),
                Kind::Paragraph
                | Kind::Heading { .. }
                | Kind::List { .. }
                | Kind::Emphasis { .. }
                | Kind::Strong { .. }
                | Kind::Code { .. }
                | Kind::Html
                | Kind::Link { .. }
                | Kind::Table
                | Kind::TableHead
                | Kind::TableRow
                | Kind::TableCell => continue,
            };
            cols = cols.saturating_add(piece_cols(&what));
            self.add_piece(what, face, true)?;
        }
        Some(cols)
    }

    fn place_items(&mut self) {
        for open in &mut self.open {
            if let Kind::Item { placed, .. } = &mut open.kind {
                *placed = true;
            }
        }
    }

    /// The start of the source line holding `at`, never before the last line's.
    fn line_at(&mut self, at: usize) -> u32 {
        let bytes = self.src.as_bytes();
        let start = bytes
            .get(..at)
            .unwrap_or(bytes)
            .iter()
            .rposition(|&b| b == b'\n' || b == b'\r')
            .map_or(0, |p| p + 1);
        self.last_at = self.last_at.max(start as u32);
        self.last_at
    }
}

#[cfg(test)]
pub(crate) fn hostile_markdown(seed: u64, bytes: usize) -> String {
    const FRAGMENTS: &[&str] = &[
        "a",
        "word",
        "b c",
        " ",
        "  ",
        "    ",
        "\n",
        "\n",
        "\n\n",
        "\r\n",
        "\t",
        "> ",
        ">",
        "- ",
        "* ",
        "+ ",
        "1. ",
        "12) ",
        "# ",
        "## ",
        " #",
        "**",
        "*",
        "_",
        "__",
        "`",
        "``",
        "```",
        "```\n",
        "~~~\n",
        "```diff\n",
        "|",
        "|",
        "|-|-|\n",
        "| a | b |\n|---|:-:|\n",
        "|a\n",
        "[",
        "]",
        "(",
        ")",
        "<",
        ">",
        "\"t\"",
        "'t'",
        "[a](b)",
        "[a](<b c> \"t\")",
        "[a]",
        "[a][b]",
        "[b]: x\n",
        "[a]: y \"t\"\n",
        "![",
        "![i](u)",
        "<http://x.y>",
        "<a@b.c>",
        "<b>",
        "</b>",
        "<div>\n",
        "<!-- c -->",
        "<pre>\na\n\nb\n</pre>\n",
        "[a](b\n)c",
        "[a](\nb)",
        "<!--",
        "&amp;",
        "&#27;",
        "&#x202e;",
        "&nLt;",
        "&",
        "&bogus;",
        "&#0;",
        "\\",
        "\\*",
        "\\q",
        "\\\n",
        "---\n",
        "===\n",
        "***\n",
        "- [ ] ",
        "[x] ",
        "한",
        "가나",
        "e\u{301}",
        "⚠\u{fe0f}",
        "\u{1b}",
        "\0",
        "\u{b}",
        "\u{c}",
        "\u{a0}",
        "\u{2028}",
        "\r",
        "+x\n",
        "-y\n",
        "~~",
        "$x$",
        "^",
        "{#i}",
        "!",
        "\u{feff}",
        "```rust &amp;\n",
        "(z)",
        "\\|",
        "https://x.y",
        "    code\n",
        "\t- ",
        "[-]: --\n",
        "[!]: <-->\n",
        "  \n",
        "|x|y|z|\n",
        "-|-\n",
        "1|2\n",
        "- [a]: b\n\n  text\n",
        "1. [a]: x\n  [b]: y\n\n   .z\n",
        "- ```\n\tx\n",
        "> ```\n>\t\tx\n",
        "-\t\tx\n",
        ">\t\t+x\n",
        "[a](b \"t\nu\")",
        "[a][b\nc]",
        "[b\nc]: z\n",
        "&#10;",
        "&#13;",
        "&NewLine;",
        "&#32;",
        "#tag\n===\n",
        "## ] #",
        "|**a**|*b*|\n|-|-|\n",
        "```diff \u{b}\n",
        "- - - -\n",
    ];
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = String::with_capacity(bytes + 32);
    while out.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push_str(FRAGMENTS[(state >> 11) as usize % FRAGMENTS.len()]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::escape::{display_piece, DISPLAY_PIECE_MAX};
    use crate::screen::tui::measure::first_unit;
    use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, LinkType, Parser, Tag, TagEnd};
    use std::cell::Cell;

    const SHOWN: Marks = Marks {
        console: false,
        surface: true,
        plain: false,
    };
    const CONSOLE: Marks = Marks {
        console: true,
        ..SHOWN
    };
    const PLAIN: Marks = Marks {
        plain: true,
        ..SHOWN
    };
    const NO_SURFACE: Marks = Marks {
        surface: false,
        ..SHOWN
    };
    const WS: [char; 4] = [' ', '\t', '\r', '\n'];

    fn formatted(src: &str, marks: Marks) -> Layout {
        layout(src, marks).unwrap_or_else(|| panic!("not formatted: {src:?}"))
    }

    fn costed(src: &str) -> Cost {
        cost(src, SHOWN).unwrap_or_else(|| panic!("no cost: {src:?}"))
    }

    fn piece_text(src: &str, layout: &Layout, piece: &Piece) -> String {
        match &piece.what {
            What::Source(at) => src[at.start as usize..at.end as usize].to_owned(),
            What::Decoded { at, len, .. } => layout.decoded(*at, *len).to_owned(),
            What::Maknae(word) => word.text().to_owned(),
            What::Pad(n) => " ".repeat(usize::from(*n)),
            What::Rule => "───".to_owned(),
        }
    }

    fn line_pieces<'l>(layout: &'l Layout, line: &Line) -> impl Iterator<Item = &'l Piece> {
        layout.first(line).iter().chain(layout.text(line))
    }

    /// Each line drawn at `width`: its first row's prefix, then its text.
    fn drawn(src: &str, layout: &Layout, width: u16) -> Vec<String> {
        layout
            .lines()
            .iter()
            .filter(|line| layout.shows(line, width))
            .map(|line| {
                line_pieces(layout, line)
                    .map(|piece| piece_text(src, layout, piece))
                    .collect()
            })
            .collect()
    }

    fn plain(src: &str) -> Vec<String> {
        drawn(src, &formatted(src, SHOWN), u16::MAX)
    }

    fn face_marks(face: Face) -> String {
        let mut marks: String = [
            (face.bold, 'b'),
            (face.italic, 'i'),
            (face.underline, 'u'),
            (face.code, 'c'),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, c)| c)
        .collect();
        marks.push_str(match face.tone {
            Tone::Text => "",
            Tone::Dim => "d",
            Tone::Line => "l",
            Tone::Code => "k",
            Tone::Added => "+",
            Tone::Removed => "-",
        });
        marks
    }

    /// Each line with every run of one face as `{marks:text}`; a code line starts with `▒`.
    fn styled_with(src: &str, marks: Marks) -> Vec<String> {
        let layout = formatted(src, marks);
        let mut out = Vec::new();
        for line in layout.lines().iter().filter(|l| layout.shows(l, u16::MAX)) {
            let mut runs: Vec<(String, String)> = Vec::new();
            for piece in line_pieces(&layout, line) {
                let (face, text) = (face_marks(piece.face), piece_text(src, &layout, piece));
                match runs.last_mut() {
                    Some((last, run)) if *last == face => run.push_str(&text),
                    _ => runs.push((face, text)),
                }
            }
            let mut drawn = String::from(if line.ground { "▒" } else { "" });
            for (face, text) in runs {
                if face.is_empty() {
                    drawn.push_str(&text);
                } else {
                    drawn.push_str(&format!("{{{face}:{text}}}"));
                }
            }
            out.push(drawn);
        }
        out
    }

    fn styled(src: &str) -> Vec<String> {
        styled_with(src, SHOWN)
    }

    #[test]
    fn a_report_in_plain_sentences_reads_as_it_was_sent() {
        assert_eq!(
            plain("One line\ntwo line.\n\nSecond para."),
            ["One line two line.", "", "Second para."]
        );
        assert_eq!(plain("a\n\n\n\nb"), ["a", "", "b"]);
        for empty in ["", " ", "\n\n", " \t\r\n  \n"] {
            assert!(formatted(empty, SHOWN).lines().is_empty(), "{empty:?}");
        }
        assert_eq!(plain("a\r\nb\r\n\r\nc\r\n"), ["a b", "", "c"]);
    }

    #[test]
    fn each_construct_takes_its_face_and_prefix() {
        for (src, lines) in [
            ("# Head", &["{b:Head}"][..]),
            ("Set\n===", &["{b:Set}"]),
            (
                "**strong** and *em* and `code`",
                &["{b:strong} and {i:em} and {ck:code}"],
            ),
            ("_em_ and __strong__", &["{i:em} and {b:strong}"]),
            ("> quoted", &["{l:▎ }{d:quoted}"]),
            ("- a\n  - b\n- c", &["• a", "  • b", "• c"]),
            ("- a\n\n> q", &["• a", "", "{l:▎ }{d:q}"]),
            ("> a\n>\n> b", &["{l:▎ }{d:a}", "{l:▎ }", "{l:▎ }{d:b}"]),
            ("8. a\n3. b", &["8. a", "3. b"]),
            (
                "- [ ] task\n- [x] done",
                &["• {d:[ ]} task", "• {d:[x]} done"],
            ),
            ("a\n\n---\n\nb", &["a", "", "{l:───}", "", "b"]),
            ("a  \nb", &["a", "b"]),
            ("a\\\nb", &["a", "b"]),
            ("```rust\nfn x() {}\n```", &["{d:rust}", "▒fn x() {}"]),
            ("```\nx\n```\n\n~~~\ny\n~~~", &["▒x", "", "▒y"]),
            (
                "```diff\n+add\n-del\n ctx\n```",
                &["{d:diff}", "▒{+:+add}", "▒{-:-del}", "▒ ctx"],
            ),
            ("[text](http://x \"T\")", &["{u:text}{d: <http://x> \"T\"}"]),
            ("![alt](p.png)", &["{d:[image: alt] <p.png>}"]),
            ("<http://x.y>", &["{u:http://x.y}"]),
            ("<div>\nhi\n</div>", &["{d:<div>}", "{d:hi}", "{d:</div>}"]),
            (
                "<pre>\na\n\n\r\nb\n</pre>\n\nc",
                &["{d:<pre>}", "{d:a}", "", "{d:b}", "{d:</pre>}", "", "c"],
            ),
            ("a <!-- c --> b", &["a {d:<!-- c -->} b"]),
            ("<!-- c -->", &["{d:<!-- c -->}"]),
            ("> ```sh\n> x\n> ```", &["{l:▎ }{d:sh}", "▒{l:▎ }x"]),
            (
                "> ```diff\n> +a\n> ```",
                &["{l:▎ }{d:diff}", "▒{l:▎ }{+:+a}"],
            ),
            ("- ```sh\n  x\n  ```", &["• {d:sh}", "▒  x"]),
            ("- ```diff\n  -a\n  ```", &["• {d:diff}", "▒  {-:-a}"]),
            ("```sh\r\nx\r\n```\r\n", &["{d:sh}", "▒x"]),
            (
                "```diff\r\n+a\r\n-b\r\n```\r\n",
                &["{d:diff}", "▒{+:+a}", "▒{-:-b}"],
            ),
            ("#tag\n===", &["{b:#tag}"]),
            ("####### seven\n===", &["{b:####### seven}"]),
            ("#\tx\n\n#", &["{b:x}", "", "{d:#}"]),
            ("[a](<b>)", &["{u:a}{d: <b>}"]),
            ("[a](  b)", &["{u:a}{d: <b>}"]),
            ("[a](b  \"t\")", &["{u:a}{d: <b> \"t\"}"]),
            ("[a](<b c> \"t\")", &["{u:a}{d: <b c> \"t\"}"]),
            ("![i](<p q> 't')", &["{d:[image: i] <p q> 't'}"]),
            ("[a\n  ](b)", &["{u:a }{d: <b>}"]),
            ("`` `a` ``", &["{ck:`a`}"]),
            ("````\n```\n", &["▒```"]),
            ("\\* and \\q", &["* and \\q"]),
            ("[a]: b \t\n\ntext", &["{d:[a]: b}", "", "text"]),
            ("> \t<!-- x", &["{l:▎ }{d:  <!-- x}"]),
            (
                "<div>\r\nhi\r\n</div>",
                &["{d:<div>}", "{d:hi}", "{d:</div>}"],
            ),
            (
                "- ```\n  if x:\n\treturn 1\n  ```",
                &["▒• if x:", "▒    return 1"],
            ),
            (">\t\tfoo", &["▒{l:▎ }  foo"]),
            ("-\t\tfoo", &["▒•   foo"]),
            ("- ```diff\n\t+a\n  ```", &["• {d:diff}", "▒    +a"]),
            (
                "> ```diff\n>\t\t-a\n> ```",
                &["{l:▎ }{d:diff}", "▒{l:▎ }  \t-a"],
            ),
            ("```diff \u{b}\n+a\n```", &["{d:diff \u{b}}", "▒{+:+a}"]),
            ("```  \u{b}\n+a\n```", &["{d:\u{b}}", "▒+a"]),
        ] {
            assert_eq!(styled(src), lines, "{src:?}");
        }
    }

    #[test]
    fn text_a_line_ending_parts_never_shares_a_line() {
        for (src, lines) in [
            (
                "1. [a]: http://good.example\n\n   .evil/x",
                &["1. [a]: http://good.example", "   ", "   .evil/x"][..],
            ),
            ("- [a]: b\n\n  text", &["• [a]: b", "  ", "  text"]),
            (
                "- [a]: b\n  [c]: d\n\n  text",
                &["• [a]: b", "  [c]: d", "  ", "  text"],
            ),
            (
                "> - [a]: b\n>\n>   text",
                &["▎ • [a]: b", "▎   ", "▎   text"],
            ),
            ("- [a]: b\n\n  [x](y)", &["• [a]: b", "  ", "  x <y>"]),
            (
                "- [a]: b\n\n  ![i](u)",
                &["• [a]: b", "  ", "  [image: i] <u>"],
            ),
            ("- [a]: b\n\n  *e*", &["• [a]: b", "  ", "  e"]),
            ("- [a]: b\n\n  &amp;", &["• [a]: b", "  ", "  &"]),
            ("a\nb", &["a b"]),
            ("`a\nb`", &["`a b`"]),
            ("a <b\nc> d", &["a <b c> d"]),
            ("[a](b \"t\nu\")", &["a <b> \"t u\""]),
            ("[a][b\nc]\n\n[b c]: /x", &["a[b c] </x>", "", "[b c]: /x"]),
            ("x &#10; y &#13; z &NewLine;", &["x   y   z  "]),
        ] {
            assert_eq!(plain(src), lines, "{src:?}");
        }
        let src = "|a|b|\n|-|-|\n|x&#10;y|z|";
        assert_eq!(drawn(src, &formatted(src, SHOWN), u16::MAX)[2], "x y  z");
    }

    #[test]
    fn a_table_s_source_form_is_each_row_as_typed_under_its_prefix() {
        let rows = ["|a|b|", "|-|-|", "|c|d|"];
        for (src, prefix) in [
            ("|a|b|\n|-|-|\n|c|d|", ["", "", ""]),
            ("> |a|b|\n> |-|-|\n> |c|d|", ["▎ ", "▎ ", "▎ "]),
            (">|a|b|\n>|-|-|\n>|c|d|", ["▎ ", "▎ ", "▎ "]),
            ("> > |a|b|\n> >|-|-|\n>>  |c|d|", ["▎ ▎ ", "▎ ▎ ", "▎ ▎ "]),
            ("- |a|b|\n  |-|-|\n  |c|d|", ["• ", "  ", "  "]),
            ("-\t|a|b|\n\t|-|-|\n\t|c|d|", ["• ", "  ", "  "]),
            ("- > |a|b|\n  > |-|-|\n  >|c|d|", ["• ▎ ", "  ▎ ", "  ▎ "]),
            ("|a|b|\r\n|-|-|\r\n|c|d|\r\n", ["", "", ""]),
            ("|a|b|\t\n|-|-| \n|c|d| \t ", ["", "", ""]),
        ] {
            let layout = formatted(src, SHOWN);
            let expected: Vec<String> = prefix
                .iter()
                .zip(rows)
                .map(|(p, r)| format!("{p}{r}"))
                .collect();
            assert_eq!(drawn(src, &layout, 0), expected, "{src:?}");
        }
        assert_eq!(plain("> a|b\n> -|-\nc|d"), ["▎ a  b", "▎ ────", "c|d"]);
        let src = "- |a|b|\n  |-|-|\n  |c|d|";
        assert_eq!(plain(src), ["• a  b", "  ────", "  c  d"]);
        assert_eq!(plain("|a|b|\n|-|-|\n|c|"), ["a  b", "────", "c   "]);
        let joined = "|a|\u{301}b|\n|-|-|";
        assert!(formatted(joined, SHOWN)
            .lines()
            .iter()
            .all(|line| line.table.is_none()));
    }

    #[test]
    fn each_line_is_placed_at_the_start_of_its_source_line() {
        for (src, at) in [
            ("a\nb\n\nc", &[0, 5, 5][..]),
            ("> a\n>\n> b", &[0, 6, 6]),
            ("```\nx\ny\n```", &[4, 6]),
            ("a\r\n\r\nb", &[0, 5, 5]),
            ("a\rb\r\rc", &[0, 5, 5]),
            ("# h\n\n|a|\n|-|\n|c|", &[0, 5, 5, 5, 9, 9, 13, 13]),
        ] {
            let layout = formatted(src, SHOWN);
            let placed: Vec<u32> = layout.lines().iter().map(|line| line.at).collect();
            assert_eq!(placed, at, "{src:?}");
        }
    }

    #[test]
    fn a_layout_holds_no_empty_piece() {
        for src in ["## ] #", "# a #", "a\n\n&amp;", "[a]()"] {
            let layout = formatted(src, SHOWN);
            for piece in &layout.pieces {
                assert!(!piece_text(src, &layout, piece).is_empty(), "{src:?}");
            }
        }
        assert_eq!(plain("## ] #"), ["]"]);
    }

    /// Every line of both forms of every table, joined.
    fn everything(src: &str, marks: Marks) -> String {
        let layout = formatted(src, marks);
        let mut all = drawn(src, &layout, 0);
        all.extend(drawn(src, &layout, u16::MAX));
        all.join("\n")
    }

    #[test]
    fn nothing_the_source_holds_is_hidden() {
        for (src, held) in [
            ("[a](b \"ti\")", &["\"ti\""][..]),
            ("[a][lab]\n\n[lab]: /x", &["a[lab] </x>", "[lab]: /x"]),
            (
                "[r]\n\n[r]: /used\n[r]: /dup\n[u]: /unused",
                &["[r]: /used", "[r]: /dup", "[u]: /unused"],
            ),
            ("> text\n>\n> [q]: /inq", &["▎ [q]: /inq"]),
            ("- item\n\n  [i]: /ini", &["  [i]: /ini"]),
            ("```a&amp;b\nx\n```", &["```a&amp;b"]),
            ("|a|b|\n|-|-|\n|c|d|e|", &["|c|d|e|"]),
            (
                "[x][d]\n\n[d]: /addr \"Title\"",
                &["x[d] </addr>", "[d]: /addr \"Title\""],
            ),
            ("a &amp;\u{b} b", &["a &\u{b} b"]),
            ("a &amp;\u{b}  \nb", &["a &\u{b}"]),
            ("a\u{b}  \nb", &["a\u{b}"]),
            ("|x|y|\n|-|-|\n|a\\\\|b|c|", &["|a\\\\|b|c|"]),
            ("\\* and \\q", &["* and \\q"]),
            ("[a](b (---))", &["(---)"]),
            ("[!]: <-->\n\ntext", &["[!]: <-->"]),
            ("[-]: --", &["[-]: --"]),
            ("|fips|ok|\n|-|-|\n|a|b|!|", &["|a|b|!|"]),
            ("a \u{b}\u{c}\n\nb", &["\u{b}\u{c}"]),
            ("#\n\ntext", &["#"]),
            ("[a](x\\_y)", &["[a](x\\_y)"]),
            (
                "[![i](p)](x\\_y) and [b](c)",
                &["[![i](p)](x\\_y) and b <c>"],
            ),
            ("`a\nb`", &["`a b`"]),
            ("Title\n=====", &["Title"]),
        ] {
            let all = everything(src, SHOWN);
            for held in held {
                assert!(
                    all.contains(held),
                    "{held:?} is not in {all:?} from {src:?}"
                );
            }
        }
    }

    #[test]
    fn a_text_reaching_past_the_source_is_not_a_slice_of_it() {
        let buffer = "abcdef";
        let source = &buffer[..4];
        assert_eq!(super::offset_in(source, &buffer[1..4]), Some(1));
        assert_eq!(super::offset_in(source, &buffer[4..4]), Some(4));
        assert_eq!(super::offset_in(source, &buffer[3..6]), None);
        assert_eq!(super::offset_in(&buffer[2..], &buffer[..3]), None);
    }

    #[test]
    fn an_entity_shows_what_it_decodes_to_and_once() {
        for (src, shown) in [
            ("&amp;", "&"),
            ("&#27;", "\u{1b}"),
            ("&#x202e;", "\u{202e}"),
            ("&nLt;", "\u{226a}\u{20d2}"),
            ("&#0;", "\u{fffd}"),
            ("&bogus;", "&bogus;"),
            ("&amp;lt;", "&lt;"),
            ("&amp;\tx", "&\tx"),
        ] {
            assert_eq!(plain(src), [shown], "{src:?}");
            let layout = formatted(src, SHOWN);
            assert_eq!(layout.decoded.capacity(), 8 * src.matches('&').count());
        }
        assert_eq!(
            formatted("&amp; &#27; &", SHOWN).decoded.as_str(),
            "&\u{1b}"
        );
        assert_eq!(formatted("no entity", SHOWN).decoded.allocated(), 0);
        assert_eq!(formatted("a&#32;b", SHOWN).decoded.as_str(), " ");
    }

    #[test]
    fn a_terminal_without_bold_or_a_surface_keeps_the_marks() {
        let src = "# H\n\n**b** *i* `c`\n\n> q\n\n```sh\nx\n```";
        assert_eq!(
            styled_with(src, SHOWN),
            [
                "{b:H}",
                "",
                "{b:b} {i:i} {ck:c}",
                "",
                "{l:▎ }{d:q}",
                "",
                "{d:sh}",
                "▒x"
            ]
        );
        assert_eq!(
            styled_with(src, CONSOLE),
            [
                "{d:# }{b:H}",
                "",
                "{d:**}{b:b}{d:**} {d:*}{i:i}{d:*} {ck:c}",
                "",
                "{l:| }{d:q}",
                "",
                "{d:sh}",
                "▒x"
            ]
        );
        assert_eq!(
            styled_with(src, PLAIN),
            [
                "{d:# }H",
                "",
                "{d:**}b{d:**} {d:*}{i:i}{d:*} {ck:c}",
                "",
                "{l:▎ }{d:q}",
                "",
                "{d:sh}",
                "▒x"
            ]
        );
        assert_eq!(
            styled_with(src, NO_SURFACE),
            [
                "{b:H}",
                "",
                "{b:b} {i:i} {d:`}{ck:c}{d:`}",
                "",
                "{l:▎ }{d:q}",
                "",
                "{d:```sh}",
                "▒x",
                "{d:```}"
            ]
        );
        assert_eq!(
            styled_with("Set\n===\n\n# a #", PLAIN),
            ["Set", "{d:===}", "", "{d:# }a{d: #}"]
        );
        assert_eq!(styled_with("#tag\n===", PLAIN), ["#tag", "{d:===}"]);
        let src = "|**a**|*b*|\n|-|-|";
        for marks in [CONSOLE, PLAIN] {
            let layout = formatted(src, marks);
            assert_eq!(layout.lines()[0].table, Some((10, Form::Aligned)));
            assert_eq!(
                drawn(src, &layout, u16::MAX),
                ["**a**  *b*", &"─".repeat(10)]
            );
        }
        assert_eq!(styled_with(src, PLAIN)[0], "{d:**}a{d:**}  {d:*}{i:b}{d:*}");
    }

    /// The columns `text` takes once escaped, unit by unit.
    fn cols_of(text: &str) -> u32 {
        let mut escaped = String::new();
        let mut buf = [0; DISPLAY_PIECE_MAX];
        for c in text.chars() {
            escaped.push_str(display_piece(c, &mut buf));
        }
        let (mut rest, mut cols) = (escaped.as_str(), 0);
        while let Some(unit) = first_unit(rest) {
            cols += u32::from(unit.cols);
            rest = &rest[unit.text.len()..];
        }
        cols
    }

    /// The column each piece of text but padding starts at, and the line's columns.
    fn placed(src: &str, layout: &Layout, line: &Line) -> (Vec<u32>, u32) {
        let (mut starts, mut col) = (Vec::new(), 0);
        for piece in layout.text(line) {
            if !matches!(piece.what, What::Pad(_)) {
                starts.push(col);
            }
            col += cols_of(&piece_text(src, layout, piece));
        }
        (starts, col)
    }

    #[test]
    fn a_table_keeps_both_forms_and_aligns_by_display_width() {
        let src = "| l | r | c |\n|:--|--:|:-:|\n| 가나 | ⚠\u{fe0f} | \u{1} |\n| a | bb | ccc |";
        let layout = formatted(src, SHOWN);
        let aligned: Vec<&Line> = layout
            .lines()
            .iter()
            .filter(|line| line.table == Some((18, Form::Aligned)))
            .collect();
        assert_eq!(aligned.len(), 4);
        assert_eq!(placed(src, &layout, aligned[0]), (vec![0, 7, 13], 18));
        assert_eq!(drawn(src, &layout, 18)[1], "─".repeat(18));
        assert_eq!(placed(src, &layout, aligned[2]), (vec![0, 6, 10], 18));
        assert_eq!(placed(src, &layout, aligned[3]), (vec![0, 6, 12], 18));
        let header = layout.text(aligned[0]);
        assert!(header
            .iter()
            .filter(|piece| matches!(piece.what, What::Source(_)))
            .all(|piece| piece.face.bold));
        assert_eq!(drawn(src, &layout, 18).len(), 4);
        assert_eq!(drawn(src, &layout, 18), drawn(src, &layout, u16::MAX));
        assert_eq!(drawn(src, &layout, 17), src.lines().collect::<Vec<_>>());
        assert_eq!(drawn(src, &layout, 0), src.lines().collect::<Vec<_>>());

        let wide = |cols: usize| format!("|{}|\n|-|", "x".repeat(cols));
        for src in [
            "|a|b|\n|-|-|\n|c|d|e|".to_owned(),
            "|a|b|\n|-|-|\n|c\td|e|".to_owned(),
            "|a|b|\n|-|-|\n|c\\\\|d|e|".to_owned(),
            wide(1025),
        ] {
            let layout = formatted(&src, SHOWN);
            assert!(
                layout.lines().iter().all(|line| line.table.is_none()),
                "{src:?}"
            );
            assert_eq!(
                drawn(&src, &layout, u16::MAX),
                src.lines().collect::<Vec<_>>()
            );
        }
        let src = wide(1024);
        let layout = formatted(&src, SHOWN);
        assert_eq!(layout.lines()[0].table, Some((1024, Form::Aligned)));
        assert_eq!(drawn(&src, &layout, 1024)[0], "x".repeat(1024));
    }

    /// The input of `family` whose `metric` is exactly at its bound, and one
    /// `filler` byte shorter, so past it. Each input's filler is a run of
    /// bytes that changes the bound and not the metric.
    fn at_the_bound(
        family: impl Fn(usize, usize) -> String,
        params: impl IntoIterator<Item = usize>,
        metric: impl Fn(&Cost, &Limits) -> (usize, usize),
        per_byte: usize,
    ) -> (String, String) {
        for param in params {
            let (used, bound) = metric(
                &costed(&family(param, 1)),
                &Limits::of(family(param, 1).len()),
            );
            if used >= bound && (used - bound) % per_byte == 0 {
                let fill = 1 + (used - bound) / per_byte;
                let at = family(param, fill);
                let (used, bound) = metric(&costed(&at), &Limits::of(at.len()));
                if used == bound && fill > 1 {
                    return (at, family(param, fill - 1));
                }
            }
        }
        panic!("no input in the family is at its bound");
    }

    #[test]
    fn a_report_past_a_bound_is_not_formatted() {
        assert_eq!(layout_bytes_max(1_000), 52_096);
        assert!(layout(&"a".repeat(FORMAT_SOURCE_MAX), SHOWN).is_some());
        assert!(layout(&"a".repeat(FORMAT_SOURCE_MAX + 1), SHOWN).is_none());

        let wide_header = |param: usize, fill: usize| {
            let (cols, rows) = (8 + 4 * (param / 20), param % 20);
            format!(
                "{}|\n{}|\n{}|{}",
                "|a".repeat(cols),
                "|-".repeat(cols),
                "|x\n".repeat(rows),
                "y".repeat(fill)
            )
        };
        let (at, past) = at_the_bound(wide_header, 0..200, |c, l| (c.events, l.events), 2);
        assert_eq!(costed(&at).events, Limits::of(at.len()).events);
        assert!(layout(&at, SHOWN).is_some());
        assert!(layout(&past, SHOWN).is_none());

        let lists = format!("{}a", "- ".repeat(8));
        let deeper = format!("{}*a*", "- ".repeat(8));
        assert_eq!((costed(&lists).depth, costed(&deeper).depth), (16, 17));
        assert!(layout(&lists, SHOWN).is_some());
        assert!(layout(&deeper, SHOWN).is_none());

        let (at, past) = (
            format!("{}10. a", "> ".repeat(10)),
            format!("{}100. a", "> ".repeat(10)),
        );
        assert_eq!((costed(&at).prefix, costed(&past).prefix), (24, 25));
        assert!(layout(&at, SHOWN).is_some());
        assert!(layout(&past, SHOWN).is_none());

        let controls = |param: usize, fill: usize| {
            let (cols, paragraphs) = (1 + param / 12, param % 12);
            format!(
                "{}{}\n\n|{}|\n|-|\n",
                "p\n\n".repeat(paragraphs),
                "f".repeat(fill),
                "\u{1}".repeat(cols)
            )
        };
        let (at, past) = at_the_bound(controls, 0..1536, |c, l| (c.layout, l.layout), 40);
        assert!(layout(&at, SHOWN).is_some());
        assert!(layout(&past, SHOWN).is_none());

        let links = |links: usize, fill: usize| {
            format!(
                "{}\n\n{}\n\n[r]: {}",
                "[a][r] ".repeat(1 + links),
                "z".repeat(fill),
                "d".repeat(200)
            )
        };
        let (at, past) = at_the_bound(links, 0..60, |c, l| (c.text, l.text), 3);
        assert!(layout(&at, SHOWN).is_some());
        assert!(layout(&past, SHOWN).is_none());
    }

    /// How many times `layout` of `src` runs the parser, and whether it formats.
    fn parses(src: &str) -> (usize, bool) {
        PARSES.with(|n| n.set(0));
        let formatted = layout(src, SHOWN).is_some();
        (PARSES.with(Cell::get), formatted)
    }

    #[test]
    fn a_line_opening_too_many_containers_is_refused_before_the_parser() {
        let markers = "> - 1. + 2) * 123456789. >>>>>>>>>";
        assert_eq!(costed(markers).markers, 16);
        assert_eq!(parses(markers).0, 1);
        let past = format!("{markers}>");
        assert_eq!(costed(&past).markers, 17);
        assert_eq!(parses(&past), (0, false));
        for (src, count) in [
            ("-\n+\t* a", 2),
            ("- -a", 1),
            ("1234567890. a", 0),
            ("1.a", 0),
            ("a - b", 0),
            ("> * * *\n\nx", 1),
            ("* - - -\n\nx", 1),
            ("+ + + a", 3),
            ("- a\r- b\r\n- c", 1),
        ] {
            assert_eq!(costed(src).markers, count, "{src:?}");
        }

        let (at, past) = (
            format!("{}-", " ".repeat(64)),
            format!("{}-", " ".repeat(65)),
        );
        assert_eq!((costed(&at).column, costed(&past).column), (64, 65));
        assert_eq!(parses(&at), (1, true));
        assert_eq!(parses(&past), (0, false));
        let (at, past) = (
            format!("{}-", "\t".repeat(16)),
            format!("{} -", "  \t".repeat(16)),
        );
        assert_eq!((costed(&at).column, costed(&past).column), (64, 65));
        assert_eq!(parses(&at), (1, true));
        assert_eq!(parses(&past), (0, false));

        for rule in [
            format!("x\n\n{}", "- ".repeat(30_000)),
            format!("x\n\n> > * *{}", " *\t".repeat(20_000)),
        ] {
            assert_eq!(parses(&rule), (1, true), "{:?}", &rule[..20]);
        }
        let fill = |head: String, line: &str| {
            let lines = (FORMAT_SOURCE_MAX - head.len()) / line.len();
            head + &line.repeat(lines)
        };
        for deep in [
            fill("- ".repeat(16_000) + "```\n", "\n"),
            fill("- ".repeat(16_384), "<!--\n"),
            fill("- ".repeat(16_384), "    a\n"),
            fill("- ".repeat(16_384), "b\n"),
            fill(">".repeat(32_768), "a\n"),
            fill("+ ".repeat(17), "\n"),
        ] {
            assert_eq!(parses(&deep), (0, false), "{:?}", &deep[..20]);
        }
    }

    #[test]
    fn an_ordinary_compact_report_is_formatted() {
        let header = (0..12)
            .map(|i| format!("h{i}"))
            .collect::<Vec<_>>()
            .join("|");
        let twelve = format!(
            "|{header}|\n|{}|\n{}",
            ["---"; 12].join("|"),
            "| 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |\n".repeat(60)
        );
        let narrow = format!("|a|b|c|\n|-|-|-|\n{}", "|n|y|n|\n".repeat(1500));
        let diff = format!("```diff\n{}```\n", "+\n-\n \n".repeat(2000));
        for src in [twelve, narrow, diff] {
            assert!(layout(&src, SHOWN).is_some(), "{:?}", &src[..40]);
        }
    }

    fn offset_in(src: &str, text: &str) -> Option<usize> {
        let (start, at) = (src.as_ptr() as usize, text.as_ptr() as usize);
        (at >= start && at + text.len() <= start + src.len()).then(|| at - start)
    }

    fn mark(consumed: &mut [bool], at: Range<usize>) {
        for byte in &mut consumed[at] {
            *byte = true;
        }
    }

    /// The bytes a named structural rule consumes, re-derived from the parser's events.
    fn consumed(src: &str, marks: Marks) -> Vec<bool> {
        let b = src.as_bytes();
        let keep = marks.console || marks.plain;
        let mut m = vec![false; b.len()];
        let mut in_prefix = vec![false; b.len()];
        let mut cur = 0;
        let (mut quotes, mut ordered, mut fences, mut links) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut heads: Vec<(Range<usize>, bool)> = Vec::new();
        let (mut head_end, mut last_cell) = (None, 0);
        for (event, r) in Parser::new_ext(src, OPTIONS).into_offset_iter() {
            let leaf = matches!(
                event,
                Event::Text(_)
                    | Event::Code(_)
                    | Event::Html(_)
                    | Event::InlineHtml(_)
                    | Event::SoftBreak
                    | Event::HardBreak
                    | Event::Rule
                    | Event::TaskListMarker(_)
            );
            if leaf {
                if r.start > cur && b[r.start - 1] == b'\\' {
                    m[r.start - 1] = true;
                }
                for head in &mut heads {
                    head.1 = true;
                }
            }
            match &event {
                Event::Code(t) if marks.surface => {
                    if let Some(a) = offset_in(src, t) {
                        mark(&mut m, r.start..a);
                        mark(&mut m, a + t.len()..r.end);
                    }
                }
                Event::HardBreak => {
                    for i in r.clone().filter(|&i| b[i] == b'\\') {
                        m[i] = true;
                    }
                }
                Event::Rule => mark(&mut m, r.clone()),
                Event::Start(Tag::BlockQuote(_)) => quotes.push(r.clone()),
                Event::Start(Tag::List(first)) => ordered.push(first.is_some()),
                Event::End(TagEnd::List(_)) => {
                    ordered.pop();
                }
                Event::Start(Tag::Item) => {
                    let item = &src[r.clone()];
                    let off =
                        r.start + item.len() - item.trim_start_matches([' ', '\t', '>']).len();
                    if ordered.last() == Some(&true) {
                        let digits = src[off..].bytes().take_while(u8::is_ascii_digit).count();
                        mark(&mut in_prefix, off..off + digits + 1);
                    } else {
                        m[off] = true;
                    }
                }
                Event::Start(Tag::Heading { .. }) => heads.push((r.clone(), false)),
                Event::End(TagEnd::Heading(level)) => {
                    let (h, has) = heads.pop().unwrap();
                    if has && !keep {
                        let setext = src[h.clone()].trim_end_matches(WS).contains(['\n', '\r']);
                        let run = if setext {
                            0
                        } else {
                            src[h.clone()].len() - src[h.clone()].trim_start_matches('#').len()
                        };
                        mark(&mut m, h.start..h.start + run);
                        let closing = match (setext, level) {
                            (false, _) => '#',
                            (true, HeadingLevel::H1) => '=',
                            (true, _) => '-',
                        };
                        let t = src[..h.end].trim_end_matches(WS);
                        let q = t.trim_end_matches(closing);
                        if q.len() >= cur {
                            mark(&mut m, q.len()..t.len());
                        }
                    }
                }
                Event::Start(Tag::Emphasis) if !keep => {
                    m[r.start] = true;
                    m[r.end - 1] = true;
                }
                Event::Start(Tag::Strong) if !keep => {
                    mark(&mut m, r.start..r.start + 2);
                    mark(&mut m, r.end - 2..r.end);
                }
                Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) => {
                    let fence = b[r.start];
                    let run = src[r.clone()].bytes().take_while(|&c| c == fence).count();
                    if marks.surface {
                        mark(&mut m, r.start..r.start + run);
                    }
                    fences.push(Some(fence as char));
                }
                Event::Start(Tag::CodeBlock(CodeBlockKind::Indented)) => fences.push(None),
                Event::End(TagEnd::CodeBlock) => {
                    if let Some(fence) = fences.pop().flatten() {
                        let t = src[..r.end].trim_end_matches(WS);
                        let q = t.trim_end_matches(fence);
                        if marks.surface && t.len() - q.len() >= 3 && q.len() >= cur {
                            mark(&mut m, q.len()..t.len());
                        }
                    }
                }
                Event::Start(Tag::Link {
                    link_type,
                    dest_url,
                    ..
                })
                | Event::Start(Tag::Image {
                    link_type,
                    dest_url,
                    ..
                }) => {
                    if matches!(link_type, LinkType::Autolink | LinkType::Email) {
                        m[r.start] = true;
                        m[r.end - 1] = true;
                    } else {
                        let opening = if matches!(event, Event::Start(Tag::Image { .. })) {
                            2
                        } else {
                            1
                        };
                        mark(&mut m, r.start..r.start + opening);
                    }
                    links.push((*link_type, offset_in(src, dest_url), dest_url.len()));
                    cur = cur.max(r.start);
                }
                Event::End(TagEnd::Link | TagEnd::Image) => {
                    let (link_type, dest, len) = links.pop().unwrap();
                    if !matches!(link_type, LinkType::Autolink | LinkType::Email) {
                        if let Some(p) = src[cur..r.end].find(']').map(|p| cur + p) {
                            m[p] = true;
                            if link_type == LinkType::Inline {
                                m[p + 1] = true;
                                m[r.end - 1] = true;
                                if let Some(a) = dest.filter(|&a| a > 0 && b[a - 1] == b'<') {
                                    m[a - 1] = true;
                                    m[a + len] = true;
                                }
                            }
                        }
                    }
                    cur = cur.max(r.end);
                }
                Event::End(TagEnd::TableCell) => last_cell = r.end,
                Event::Start(Tag::TableRow) | Event::End(TagEnd::Table) => {
                    if let Some(from) = head_end.take() {
                        let to = if matches!(event, Event::End(_)) {
                            r.end
                        } else {
                            r.start
                        };
                        for i in (from..to).filter(|&i| b"|-:".contains(&b[i])) {
                            m[i] = true;
                        }
                    }
                }
                _ => {}
            }
            if let Event::End(TagEnd::TableRow | TagEnd::TableHead) = event {
                let closing = src[last_cell.max(r.start)..r.end]
                    .find('|')
                    .map(|p| last_cell.max(r.start) + p);
                for i in r
                    .clone()
                    .filter(|&i| b[i] == b'|' && closing.is_none_or(|c| i <= c))
                {
                    m[i] = true;
                }
                if let Event::End(TagEnd::TableHead) = event {
                    head_end = Some(r.end);
                }
            }
            if leaf {
                cur = cur.max(r.end);
            }
        }
        let mut start = 0;
        while start < b.len() {
            let end = src[start..]
                .find(['\n', '\r'])
                .map_or(b.len(), |p| start + p + 1);
            let depth = quotes
                .iter()
                .filter(|q| q.start < end && q.end > start)
                .count();
            let mut seen = 0;
            for i in start..end {
                match b[i] {
                    b' ' | b'\t' => {}
                    b'>' if seen < depth => {
                        m[i] = true;
                        seen += 1;
                    }
                    _ if m[i] || in_prefix[i] => {}
                    _ => break,
                }
            }
            start = end;
        }
        m
    }

    /// The `&…;` runs the parser decoded, with what each decodes to.
    fn entities(src: &str) -> Vec<(Range<usize>, String)> {
        let mut out = Vec::new();
        for (event, r) in Parser::new_ext(src, OPTIONS).into_offset_iter() {
            if let Event::Text(t) = &event {
                if offset_in(src, t).is_none() && src[r.clone()].starts_with('&') {
                    if let Some(semi) = src[r.clone()].find(';') {
                        out.push((r.start..r.start + semi + 1, t.to_string()));
                    }
                }
            }
        }
        out
    }

    fn is_ending(c: char) -> bool {
        c == '\n' || c == '\r'
    }

    /// The line endings Markdown joins into one line, and the destinations a
    /// reference link repeats from its definition.
    fn joins(src: &str) -> (Vec<bool>, Vec<Range<usize>>) {
        let (mut joined, mut repeated) = (vec![false; src.len()], Vec::new());
        for (event, r) in Parser::new_ext(src, OPTIONS).into_offset_iter() {
            match &event {
                Event::SoftBreak | Event::Code(_) | Event::InlineHtml(_) => {
                    mark(&mut joined, r.clone())
                }
                Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => {
                    mark(&mut joined, r.clone());
                    if let Some(a) = offset_in(src, dest_url).filter(|a| !r.contains(a)) {
                        repeated.push(a..a + dest_url.len());
                    }
                }
                _ => {}
            }
        }
        (joined, repeated)
    }

    /// Each code block's lines as the parser sends its text. A text that
    /// starts with LF right after a CR, sent or skipped, ends one line with
    /// both; any other line ending the parser skips between texts ends a line.
    fn code_lines(src: &str) -> Vec<String> {
        let (mut lines, mut code, mut last) = (Vec::new(), None::<String>, None::<Range<usize>>);
        for (event, r) in Parser::new_ext(src, OPTIONS).into_offset_iter() {
            match event {
                Event::Start(Tag::CodeBlock(_)) => (code, last) = (Some(String::new()), None),
                Event::Text(t) => {
                    if let Some(code) = &mut code {
                        let split = last
                            .as_ref()
                            .is_some_and(|l| l.end == r.start && src[l.clone()].ends_with('\r'));
                        let t = match t.strip_prefix('\n') {
                            Some(rest) if split => rest,
                            _ => &t,
                        };
                        let skipped = last.as_ref().is_some_and(|l| {
                            let gap = &src[l.end..r.start];
                            gap.contains(is_ending) && !(gap.ends_with('\r') && t.starts_with('\n'))
                        });
                        if skipped && !code.ends_with('\n') {
                            code.push('\n');
                        }
                        code.push_str(&t.replace("\r\n", "\n").replace('\r', "\n"));
                        last = Some(r);
                    }
                }
                Event::End(TagEnd::CodeBlock) => {
                    let text = code.take().unwrap();
                    let mut block: Vec<String> = text.split('\n').map(str::to_owned).collect();
                    if block.len() > 1 && text.ends_with('\n') {
                        block.pop();
                    }
                    lines.extend(block);
                }
                _ => {}
            }
        }
        lines
    }

    /// Each table row as the parser places it, past its container's prefix.
    fn table_rows(src: &str) -> Vec<Range<u32>> {
        Parser::new_ext(src, OPTIONS)
            .into_offset_iter()
            .filter(|(event, _)| matches!(event, Event::Start(Tag::TableHead | Tag::TableRow)))
            .map(|(_, r)| range(r.start..r.start + src[r].trim_end_matches(WS).len()))
            .collect()
    }

    fn accounted_for(src: &str, marks: Marks, layout: &Layout) {
        let sources: Vec<&Range<u32>> = layout
            .lines()
            .iter()
            .filter(|line| layout.shows(line, 0))
            .flat_map(|line| layout.text(line))
            .filter_map(|piece| match &piece.what {
                What::Source(at) => Some(at),
                _ => None,
            })
            .collect();
        for row in table_rows(src) {
            assert!(
                sources.contains(&&row),
                "row {row:?} of {src:?} with {marks:?}"
            );
        }
        let (consumed, entities) = (consumed(src, marks), entities(src));
        let (joined, repeated) = joins(src);
        for piece in &layout.pieces {
            let text = piece_text(src, layout, piece);
            assert!(
                !text.is_empty() && !text.contains(is_ending),
                "piece {text:?} of {src:?} with {marks:?}"
            );
        }
        let code: Vec<String> = layout
            .lines()
            .iter()
            .filter(|line| line.ground)
            .map(|line| {
                layout
                    .text(line)
                    .iter()
                    .map(|piece| piece_text(src, layout, piece))
                    .collect()
            })
            .collect();
        assert_eq!(code, code_lines(src), "code of {src:?} with {marks:?}");
        for width in [0, u16::MAX] {
            let lines: Vec<&Line> = layout
                .lines()
                .iter()
                .filter(|line| layout.shows(line, width))
                .collect();
            let mut shown = vec![false; src.len()];
            for line in &lines {
                for piece in line_pieces(layout, line).chain(layout.rest(line)) {
                    if let What::Source(at) = &piece.what {
                        mark(&mut shown, at.start as usize..at.end as usize);
                    }
                }
            }
            let decoded: Vec<&(Range<usize>, String)> = entities
                .iter()
                .filter(|(at, text)| !shown[at.start] && !text.contains(is_ending))
                .collect();
            let mut decodes = vec![false; src.len()];
            for (at, _) in entities.iter().filter(|(at, _)| !shown[at.start]) {
                mark(&mut decodes, at.clone());
            }
            let drawn: Vec<&str> = lines
                .iter()
                .flat_map(|line| layout.text(line))
                .filter_map(|piece| match &piece.what {
                    What::Decoded { at, len, .. } => Some(layout.decoded(*at, *len)),
                    _ => None,
                })
                .collect();
            let wanted: Vec<&str> = decoded.iter().map(|(_, text)| text.as_str()).collect();
            assert_eq!(
                drawn, wanted,
                "entities of {src:?} at width {width} with {marks:?}"
            );
            for (i, c) in src.char_indices() {
                assert!(
                    WS.contains(&c) || shown[i] || consumed[i] || decodes[i],
                    "byte {i} ({c:?}) of {src:?} is hidden at width {width} with {marks:?}"
                );
            }
            let mut entity = decoded.iter().map(|(at, _)| at.clone());
            for line in &lines {
                let (mut last, mut space) = (None::<usize>, false);
                for piece in layout.text(line) {
                    let at = match &piece.what {
                        What::Source(at) => {
                            let at = at.start as usize..at.end as usize;
                            (!repeated.contains(&at)).then_some(at)
                        }
                        What::Decoded { .. } => entity.next(),
                        What::Maknae(Word::Space | Word::AddressOpen | Word::AddressClose) => {
                            space = true;
                            None
                        }
                        What::Maknae(_) | What::Pad(_) | What::Rule => None,
                    };
                    let Some(at) = at else { continue };
                    if let Some(end) = last.filter(|&end| end <= at.start) {
                        for e in (end..at.start).filter(|&e| is_ending(src.as_bytes()[e] as char)) {
                            assert!(
                                joined[e] && space,
                                "byte {e} of {src:?} is a line ending inside a line, width {width} with {marks:?}"
                            );
                        }
                    }
                    (last, space) = (Some(at.end), false);
                }
            }
        }
    }

    /// Every bound holds, and the peak each was checked at covers what the layout holds.
    fn bounded(src: &str, marks: Marks, layout: &Layout) {
        let (len, amps) = (src.len(), src.matches('&').count());
        let limits = Limits::of(len);
        let peak = cost(src, marks).unwrap();
        let placed =
            layout.lines.len() * size_of::<Line>() + layout.pieces.len() * size_of::<Piece>();
        assert!(peak.layout >= placed, "{src:?}");
        assert!(layout.bytes() <= limits.layout + 8 * amps, "{src:?}");
        assert!(layout.bytes() <= layout_bytes_max(len), "{src:?}");
        let held = layout.lines.len() * size_of::<Line>()
            + layout.pieces.len() * size_of::<Piece>()
            + layout.decoded.capacity();
        assert!(layout.bytes() >= held, "{src:?}");
        assert_eq!(layout.decoded.capacity(), 8 * amps);
        let (mut text, mut at) = (0, 0);
        for line in layout.lines() {
            assert!(layout.prefix_cols(line) <= PREFIX_COLS_MAX);
            let rest: u16 = layout
                .rest(line)
                .iter()
                .map(|piece| piece_cols(&piece.what))
                .sum();
            assert_eq!(rest, layout.prefix_cols(line), "{src:?}");
            assert!(line.at >= at && line.at as usize <= len, "{src:?}");
            at = line.at;
            for piece in line_pieces(layout, line).chain(layout.rest(line)) {
                match &piece.what {
                    What::Source(r) => {
                        assert!(
                            src.get(r.start as usize..r.end as usize).is_some(),
                            "{src:?}"
                        );
                        text += (r.end - r.start) as usize;
                    }
                    What::Decoded {
                        at,
                        len,
                        source,
                        typed,
                    } => {
                        let decoded = layout.decoded.as_str();
                        let at = *at as usize;
                        assert!(decoded.get(at..at + usize::from(*len)).is_some());
                        let typed =
                            src.get(*source as usize..*source as usize + usize::from(*typed));
                        assert!(
                            typed.is_some_and(|t| t.starts_with('&') && t.ends_with(';')),
                            "{typed:?} {src:?}"
                        );
                        text += usize::from(*len);
                    }
                    What::Maknae(_) | What::Pad(_) | What::Rule => {}
                }
            }
        }
        assert!(text <= limits.text && text <= peak.text, "{src:?}");
    }

    #[test]
    fn generated_markdown_is_accounted_for_and_bounded() {
        let kept = Marks {
            console: true,
            surface: false,
            plain: true,
        };
        let (mut tried, mut formatted) = (0, 0);
        for seed in 0..700_u64 {
            let src = hostile_markdown(seed, 1 + (seed as usize * 37) % 300);
            for marks in [SHOWN, kept] {
                tried += 1;
                if let Some(layout) = layout(&src, marks) {
                    formatted += 1;
                    accounted_for(&src, marks, &layout);
                    bounded(&src, marks, &layout);
                }
            }
        }
        for seed in 0..3_u64 {
            let src = hostile_markdown(seed, 8192);
            tried += 1;
            if let Some(layout) = layout(&src, SHOWN) {
                formatted += 1;
                accounted_for(&src, SHOWN, &layout);
                bounded(&src, SHOWN, &layout);
            }
        }
        assert!(
            formatted * 20 >= tried * 19,
            "{formatted} of {tried} formatted"
        );
    }

    #[test]
    fn a_table_of_mostly_padding_has_only_its_source_form() {
        let table = |rows: usize| format!("|{}|\n|-|\n{}", "a".repeat(1000), "bb\n".repeat(rows));
        let aligned = |src: &str| {
            let layout = layout(src, SHOWN).expect("formatted");
            let lines = layout.lines().iter();
            lines
                .filter(|line| matches!(line.table, Some((_, Form::Aligned))))
                .count()
        };
        assert!(table(21_000).len() < FORMAT_SOURCE_MAX);
        assert_eq!(aligned(&table(21_000)), 0);
        assert_eq!(aligned(&table(10)), 12);
        let fitted = |wide: usize| format!("|{}|\n|-|\n{}", "a".repeat(wide), "bb\n".repeat(30));
        assert_eq!(32 * 715, Limits::of(fitted(715).len()).aligned);
        assert_eq!((aligned(&fitted(715)), aligned(&fitted(716))), (32, 0));
        let tables = aligned(&(table(10) + "\n\n").repeat(40)) / 12;
        assert!((2..40).contains(&tables), "{tables}");
    }
}
