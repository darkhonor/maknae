use super::measure::{first_unit, Fill};
use super::place::{place_row, Placed, CUT};
use super::theme::{Glyph, Look, Role};
use super::{CELL_BYTES, MAX_COLS};
use crate::screen::editor::Editor;
use crate::screen::escape::{display_piece, DISPLAY_PIECE_MAX};
use crate::screen::rows::{draw_text, text_rows, Page, Row};
use crate::screen::viewport::{Pos, Viewport};
use crate::screen::{HeaderState, MenuItem, Summary};
use crate::tasking::text::{header_state, spin, task_words, warns};
use maknae_client::{Body, EntryId, FixedText, Flow};
use maknae_proto::BannerSpec;
use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use ratatui::style::Style;
use std::iter::{once, repeat_n};
use std::ops::Range;
use zeroize::Zeroizing;

const TOO_SMALL: &str = "terminal too small";

pub(crate) const MIN_COLS: u16 = 40;
/// Logo 2, rule 1, conversation 3, input box 3, bottom row 1.
pub(crate) const MIN_ROWS: u16 = 10;
pub(crate) const TEXT_COLS_MAX: u16 = 110;
/// The columns of an entry's mark, between the frame's edge and the text.
const GUTTER: u16 = 2;
const INPUT_ROWS_MAX: usize = 3;
const MENU_ROWS_MAX: usize = 9;
const MENU_COLS: u16 = 62;
/// Above this width the conversation and the input are centred in [`CENTRED_COLS`].
const WIDE_COLS: u16 = 130;
const CENTRED_COLS: u16 = 114;
/// From this width the header, the bottom row and the first screen show in full.
const FULL_COLS: u16 = 100;
const FULL_FIRST_ROWS: u16 = 20;
/// The header's lines start in this column, right of the logo.
const BESIDE_LOGO: u16 = 28;
/// A row of the widest window, and room for one more piece: a row copied short
/// is always past its byte budget.
const LINE_BYTES: usize = MAX_COLS as usize * CELL_BYTES + DISPLAY_PIECE_MAX;
const NEWLINE: &str = "\\u{000a}";

const LOGO: [&str; 2] = ["█▀▄▀█ ▄▀█ █▄▀ █▄ █ ▄▀█ █▀▀", "█ ▀ █ █▀█ █ █ █ ▀█ █▀█ ██▄"];
const LARGE_LOGO: [&str; 6] = [
    "███╗   ███╗ █████╗ ██╗  ██╗███╗   ██╗ █████╗ ███████╗",
    "████╗ ████║██╔══██╗██║ ██╔╝████╗  ██║██╔══██╗██╔════╝",
    "██╔████╔██║███████║█████╔╝ ██╔██╗ ██║███████║█████╗  ",
    "██║╚██╔╝██║██╔══██║██╔═██╗ ██║╚██╗██║██╔══██║██╔══╝  ",
    "██║ ╚═╝ ██║██║  ██║██║  ██╗██║ ╚████║██║  ██║███████╗",
    "╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝",
];
const STICK: [&str; 6] = [
    "  ▄█████▄  ",
    " ██✦██████ ",
    " █████✧███ ",
    "  ▀█████▀  ",
    "    ▐█▌    ",
    "    ▐█▌    ",
];
const CONSOLE_STICK: [&str; 6] = [
    "  ▄█████▄  ",
    " ██•██████ ",
    " █████•███ ",
    "  ▀█████▀  ",
    "    ███    ",
    "    ███    ",
];
const STICK_COLS: u16 = 11;
const LARGE_COLS: u16 = 65;
const SMALL_FIRST_COLS: u16 = 62;
const TAGLINE: &str = "the youngest in the room. asks the kernel first.";
const HINT_COLS: u16 = 7;

/// What the session knows of where it runs, read once at its start.
pub(crate) struct Facts {
    pub agent: String,
    /// The agents the person may task, when every agent's standing was decided.
    pub agents: Option<usize>,
    pub directory: String,
    /// What a request sent now would ask to bind.
    pub binds: Vec<String>,
}

pub(crate) struct Scene<'a> {
    pub banner: Option<&'a BannerSpec>,
    pub facts: &'a Facts,
    pub summary: &'a Summary,
    pub page: &'a mut Page,
    pub viewport: &'a mut Viewport,
    pub editor: &'a Editor,
    pub menu: &'a [MenuItem],
}

/// Draws the session's regions into a buffer, every string escaped and placed by
/// [`place_row`] through one row buffer.
pub(crate) struct View {
    look: Look,
    line: FixedText,
    rows: Vec<Row>,
    input: Vec<Row>,
    /// The editor's revision and the width `input` was made for.
    input_of: Option<(u64, u16)>,
    /// The rows of each entry the last frame placed whole, at text width `width`.
    runs: Runs,
    width: u16,
    #[cfg(test)]
    wraps: usize,
}

impl View {
    pub(crate) fn new(look: Look) -> View {
        View {
            look,
            line: FixedText::with_capacity(LINE_BYTES),
            rows: Vec::new(),
            input: Vec::new(),
            input_of: None,
            runs: Runs::default(),
            width: 0,
            #[cfg(test)]
            wraps: 0,
        }
    }

    /// Records in `page` the rows the last frame placed whole, once it is written.
    pub(crate) fn mark(&self, page: &mut Page) {
        for (id, rows) in &self.runs.0 {
            page.mark_rows(*id, self.width, rows.clone());
        }
    }

    /// Draws `scene` into `buf`; where the cursor shows, if it does.
    pub(crate) fn draw(&mut self, scene: Scene<'_>, buf: &mut Buffer) -> Option<Position> {
        let Rect {
            width: w,
            height: h,
            ..
        } = buf.area;
        self.runs.0.clear();
        if w == 0 || h == 0 {
            return None;
        }
        buf.set_style(buf.area, self.look.style(Role::Text));
        let mut paint = Paint {
            look: self.look,
            line: &mut self.line,
            buf,
        };
        let b = u16::from(scene.banner.is_some());
        let banner_x = scene
            .banner
            .map(|spec| paint.banner_x(&spec.text, w.saturating_sub(2)));
        if w < MIN_COLS || h < MIN_ROWS + 2 * b || banner_x.is_some_and(|x| x.is_none()) {
            paint.too_small(scene.banner);
            return None;
        }
        let col = if w > WIDE_COLS { CENTRED_COLS } else { w };
        let cx = (w - col) / 2;
        let text_cols = col - 6;
        let revision = (scene.editor.revision(), text_cols);
        if self.input_of != Some(revision) {
            text_rows(scene.editor.text(), text_cols, &mut self.input);
            if self.input.capacity() / 4 > self.input.len() {
                self.input.shrink_to_fit();
            }
            self.input_of = Some(revision);
            #[cfg(test)]
            {
                self.wraps += 1;
            }
        }

        let summary = scene.summary;
        let header = Header::new(summary, scene.facts.agents, self.look);
        let state = header.state();
        let counts = header.counts();
        let news = header.news();
        let joined = if counts.is_empty() {
            state.to_vec()
        } else {
            [&state[..], &[Header::SEPARATOR], &counts[..]].concat()
        };
        let beside = w - BESIDE_LOGO - 1;
        let one_row = w >= FULL_COLS && paint.fit(&joined, beside).is_some();
        let news_beside = one_row && paint.fit(&news, beside).is_some();
        let state_own = !one_row && paint.fit(&state, beside).is_none();
        let counts_own = !one_row && paint.fit(&counts, beside).is_none();

        let mut spare = h - 2 * b - MIN_ROWS;
        let state_row = take(&mut spare, state_own);
        let counts_row = take(&mut spare, counts_own);
        let news_row = take(&mut spare, !news_beside && !news.is_empty());
        let task_row = take(&mut spare, summary.newest.is_some());
        let mut shown = 1;
        while shown < self.input.len().min(INPUT_ROWS_MAX) && take(&mut spare, true) {
            shown += 1;
        }

        let top = b;
        for (y, row) in (top..).zip(LOGO) {
            paint.art(1, y, row, gradient);
        }
        if one_row {
            paint.right(BESIDE_LOGO, top, beside, &joined);
            if !news_row {
                let news = header.news_in(&mut paint, beside);
                paint.right(BESIDE_LOGO, top + 1, beside, &news);
            }
        } else {
            if !state_row {
                paint.right(BESIDE_LOGO, top, beside, &state);
            }
            if !counts_row {
                paint.right(BESIDE_LOGO, top + 1, beside, &counts);
            }
        }
        let mut y = top + 2;
        let news_own = header.news_in(&mut paint, w - 2);
        for (own, parts) in [
            (state_row, &state[..]),
            (counts_row, &counts),
            (news_row, &news_own),
        ] {
            if own {
                paint.right(1, y, w - 2, parts);
                y += 1;
            }
        }
        paint.put(0, y, w, repeat_n('─', usize::from(w)), Role::Line);
        let region = y + 1;

        let bottom = h - 1 - b;
        let input_top = bottom - u16::try_from(shown).unwrap_or(0) - 2;
        let below = |tag: bool| {
            let mut spare = spare;
            let tag_row = take(&mut spare, tag);
            let items = if spare < 3 {
                0
            } else {
                scene
                    .menu
                    .len()
                    .min(MENU_ROWS_MAX)
                    .min(usize::from(spare - 2))
            };
            let menu_rows = if items > 0 {
                u16::try_from(items).unwrap_or(0) + 2
            } else {
                0
            };
            let menu_top = input_top - menu_rows;
            let region_end = menu_top - u16::from(task_row) - u16::from(tag_row);
            (tag_row, items, menu_top, region_end)
        };
        let text_cols = (col - 4).min(TEXT_COLS_MAX);
        let (page, viewport) = (scene.page, scene.viewport);
        let (mut tag_row, mut items, mut menu_top, mut region_end) = below(false);
        viewport.fit(text_cols, region_end - region);
        let top = viewport.top(page);
        if new_below(page, viewport, top, text_cols, region_end - region) > 0 {
            let tagged = below(true);
            // A tag that cost the menu its last item would leave a taller region, and end a hold.
            if tagged.1 > 0 || items == 0 {
                (tag_row, items, menu_top, region_end) = tagged;
                viewport.fit(text_cols, region_end - region);
            }
        }
        if task_row {
            paint.task_line(cx + 1, menu_top - 1, col - 2, summary);
        }
        if items > 0 {
            let more = scene.menu.len() - items;
            paint.menu(cx, menu_top, MENU_COLS.min(col), &scene.menu[..items], more);
        }
        let area = Rect::new(cx, region, col, region_end - region);
        if let Some(top) = viewport.top(page) {
            self.width = text_cols;
            let ended =
                paint.conversation(page, top, area, text_cols, &mut self.rows, &mut self.runs);
            let new = new_below(page, viewport, Some(top), text_cols, area.height);
            if tag_row && new > 0 {
                paint.new_below(cx, region_end, col, new);
            }
            let start = page.first_item().map(|item| Pos { item, row: 0 });
            let more = start.is_some_and(|first| page.next_item(first.item).is_some());
            if more && !(ended && start == Some(top)) {
                paint.scroll_column(page, viewport.following(), top, area);
            }
        } else if page.first_item().is_none() && scene.menu.is_empty() {
            paint.first_screen(area, &scene.facts.agent);
        }
        let cursor = paint.input(cx, input_top, col, scene.editor, &self.input, shown);
        let waiting = !(one_row || news_row) && header.waiting();
        paint.bottom_row(
            bottom,
            scene.facts,
            viewport.following(),
            waiting.then(|| header.waiting_pill()),
        );
        if let (Some(spec), Some(Some(x))) = (scene.banner, banner_x) {
            paint.banner(spec, x, 0);
            paint.banner(spec, x, h - 1);
        }
        Some(cursor)
    }
}

/// The entries not yet seen after the last with a text row in `height` rows
/// from `top`, while the viewport is held.
fn new_below(
    page: &mut Page,
    viewport: &Viewport,
    top: Option<Pos>,
    width: u16,
    height: u16,
) -> u32 {
    let Some(mut pos) = top.filter(|_| !viewport.following()) else {
        return 0;
    };
    let (mut left, mut last) = (u32::from(height), None);
    while left > 0 {
        let lead = page.lead(pos.item).rows();
        let rows = (lead + page.item_rows(pos.item, width)).saturating_sub(pos.row);
        if pos.row + rows.min(left) > lead && pos.item != EntryId::DROPPED_NOTICE {
            last = Some(pos.item);
        }
        left = left.saturating_sub(rows);
        match page.next_item(pos.item) {
            Some(item) => pos = Pos { item, row: 0 },
            None => break,
        }
    }
    last.map_or(0, |id| page.unseen_after(id))
}

/// The rows of each entry placed whole, as runs of rows one after another.
#[derive(Default)]
struct Runs(Vec<(EntryId, Range<u32>)>);

impl Runs {
    /// Row `row` of `id` was placed, `whole` or not; one not whole ends its run.
    fn push(&mut self, id: EntryId, row: u32, whole: bool) {
        if !whole {
            return;
        }
        match self.0.last_mut() {
            Some((at, rows)) if *at == id && rows.end == row => rows.end += 1,
            _ => self.0.push((id, row..row + 1)),
        }
    }
}

/// Takes one of the `spare` rows for a region that wants it.
fn take(spare: &mut u16, want: bool) -> bool {
    let got = want && *spare > 0;
    *spare -= u16::from(got);
    got
}

/// The connection is not known: the counts are as they were last read.
fn stale(state: HeaderState) -> bool {
    match state {
        HeaderState::LoginEnded
        | HeaderState::Unreachable
        | HeaderState::Unreadable
        | HeaderState::NoIdentity
        | HeaderState::Clock => true,
        HeaderState::Removed
        | HeaderState::Contained
        | HeaderState::Withdrawn
        | HeaderState::Connecting
        | HeaderState::Connected => false,
    }
}

fn gradient(at: usize, of: usize, _: char) -> Role {
    Role::Logo(u8::try_from(at * 6 / of.max(1)).unwrap_or(u8::MAX))
}

#[derive(Clone, Copy)]
struct Part<'t> {
    text: &'t str,
    role: Role,
}

impl<'t> Part<'t> {
    fn new(text: &'t str, role: Role) -> Part<'t> {
        Part { text, role }
    }
}

/// The header's words for a [`Summary`]: counts and states only, never text of the conversation.
struct Header {
    look: Look,
    state: HeaderState,
    stale: bool,
    /// The task list was read, so the task counts are known.
    counted: bool,
    agents: Option<(String, &'static str)>,
    tasks: String,
    tasks_word: &'static str,
    held: String,
    news: String,
    /// The news named shortly, with the held tasks, then without them.
    brief: [String; 2],
    quiet: bool,
    waiting: String,
}

impl Header {
    const SEPARATOR: Part<'static> = Part {
        text: " │ ",
        role: Role::Line,
    };

    fn new(summary: &Summary, agents: Option<usize>, look: Look) -> Header {
        let state = summary.state;
        let stale = stale(state);
        let counts = summary.counts;
        let (tasks, held) = counts.map_or((0, 0), |c| (c.tasks, c.held));
        let reports = summary.reports_waiting;
        let mut news = Vec::new();
        if reports > 0 {
            news.push(format!(
                "{} waiting: scroll down to read on",
                plural(reports, "report")
            ));
        }
        if summary.notice_waiting {
            news.push("a notice is waiting: scroll down to read on".to_string());
        }
        if held > 0 {
            news.push(format!("{} on hold", plural(held, "task")));
        }
        let quiet = news.is_empty();
        if quiet && !stale && counts.is_some() {
            news.push("nothing waiting".to_string());
        }
        let waiting = match (reports, summary.notice_waiting) {
            (0, false) => String::new(),
            (0, true) => "a notice is waiting".to_string(),
            (n, false) => format!("{} waiting", plural(n, "report")),
            (n, true) => format!("{}, a notice waiting", plural(n, "report")),
        };
        let on_hold = (held > 0).then(|| format!("{} on hold", plural(held, "task")));
        let brief = match (waiting.is_empty(), on_hold) {
            (true, on_hold) => [
                on_hold.clone().unwrap_or_default(),
                on_hold.unwrap_or_default(),
            ],
            (false, Some(on_hold)) => [format!("{waiting} · {on_hold}"), waiting.clone()],
            (false, None) => [waiting.clone(), waiting.clone()],
        };
        let waiting = if waiting.is_empty() {
            waiting
        } else {
            format!(" {waiting} ")
        };
        Header {
            look,
            state,
            stale,
            counted: counts.is_some(),
            agents: agents.map(|n| (n.to_string(), if n == 1 { " agent" } else { " agents" })),
            tasks: tasks.to_string(),
            tasks_word: if tasks == 1 { " task" } else { " tasks" },
            held: if held > 0 {
                format!(" {held} held ")
            } else {
                String::new()
            },
            news: news.join(" · "),
            brief,
            quiet,
            waiting,
        }
    }

    fn state(&self) -> [Part<'_>; 3] {
        let (glyph, role, word) = match self.state {
            HeaderState::LoginEnded
            | HeaderState::Unreachable
            | HeaderState::Unreadable
            | HeaderState::NoIdentity
            | HeaderState::Clock => (Glyph::LinkDown, Role::Bad, Role::Bad),
            HeaderState::Removed | HeaderState::Contained | HeaderState::Withdrawn => {
                (Glyph::LinkUp, Role::Warn, Role::Warn)
            }
            HeaderState::Connecting => (Glyph::LinkUp, Role::Dim, Role::Dim),
            HeaderState::Connected => (Glyph::LinkUp, Role::Good, Role::Dim),
        };
        [
            Part::new(self.look.glyph(glyph), role),
            Part::new(" ", word),
            Part::new(header_state(self.state), word),
        ]
    }

    /// Empty when no count is known.
    fn counts(&self) -> Vec<Part<'_>> {
        let mut parts = Vec::new();
        if let Some((n, word)) = &self.agents {
            parts.extend([Part::new(n, Role::Agent), Part::new(word, Role::Text)]);
        }
        if !self.counted {
            return parts;
        }
        if !parts.is_empty() {
            parts.push(Self::SEPARATOR);
        }
        parts.extend([
            Part::new(&self.tasks, Role::Agent),
            Part::new(self.tasks_word, Role::Text),
        ]);
        if !self.held.is_empty() {
            parts.extend([
                Part::new(" ", Role::Text),
                Part::new(&self.held, Role::WarnPill),
            ]);
        }
        if self.stale {
            parts.push(Part::new(" (last known)", Role::Dim));
        }
        parts
    }

    /// Empty when nothing is to be said.
    fn news(&self) -> Vec<Part<'_>> {
        if self.news.is_empty() {
            return Vec::new();
        }
        let role = if self.quiet { Role::Dim } else { Role::Warn };
        vec![Part::new(&self.news, role)]
    }

    /// The news in the first of its forms that is whole in `width` columns, else its shortest.
    fn news_in(&self, paint: &mut Paint<'_, '_>, width: u16) -> Vec<Part<'_>> {
        let long = self.news();
        if long.is_empty() || paint.fit(&long, width).is_some() {
            return long;
        }
        let role = long[0].role;
        let [held, short] = &self.brief;
        let held = [Part::new(held, role)];
        if paint.fit(&held, width).is_some() {
            return held.to_vec();
        }
        vec![Part::new(short, role)]
    }

    /// Reports or a notice wait for room.
    fn waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    fn waiting_pill(&self) -> Part<'_> {
        Part::new(&self.waiting, Role::WarnPill)
    }
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

/// The view's one way into the buffer.
struct Paint<'v, 'b> {
    look: Look,
    line: &'v mut FixedText,
    buf: &'b mut Buffer,
}

impl Paint<'_, '_> {
    /// Places what `text` shows in one row from (`x`, `y`), in at most `width` columns.
    fn put(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        text: impl IntoIterator<Item = char>,
        role: Role,
    ) -> Placed {
        self.put_styled(x, y, width, text, self.look.style(role))
    }

    fn put_styled(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        text: impl IntoIterator<Item = char>,
        style: Style,
    ) -> Placed {
        self.copy(text, width);
        let placed = place_row(self.buf, x, y, width, self.line.as_str(), style);
        self.line.clear();
        placed
    }

    /// Copies what `text` shows into the row buffer, past `width`'s bytes no further.
    fn copy(&mut self, text: impl IntoIterator<Item = char>, width: u16) {
        let mut piece = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
        for c in text {
            if push(self.line, c, &mut piece, width) == Flow::Stop {
                break;
            }
        }
    }

    /// The columns `text` takes placed whole in `width` columns, if it is.
    fn cols(&mut self, text: impl IntoIterator<Item = char>, width: u16) -> Option<u16> {
        self.copy(text, width);
        let cols = whole(self.line.as_str(), width);
        self.line.clear();
        cols
    }

    /// The columns `parts` take placed whole one after another in `width`, if they are.
    fn fit(&mut self, parts: &[Part<'_>], width: u16) -> Option<u16> {
        let mut used = 0;
        for part in parts {
            used += self.cols(part.text.chars(), width - used)?;
        }
        Some(used)
    }

    /// Places `parts` one after another from `x`; when they do not all fit, the
    /// row ends in [`CUT`] after the last that does. Returns the columns placed.
    fn parts(&mut self, x: u16, y: u16, width: u16, parts: &[Part<'_>]) -> u16 {
        let last = parts.iter().rposition(|p| !p.text.is_empty());
        let mut used = 0;
        for (i, part) in parts.iter().enumerate().filter(|(_, p)| !p.text.is_empty()) {
            let left = width - used;
            if Some(i) != last
                && self
                    .cols(part.text.chars(), left.saturating_sub(1))
                    .is_none()
            {
                let placed = self.put(
                    x + used,
                    y,
                    left,
                    part.text.chars().chain(CUT.chars()),
                    part.role,
                );
                return used + placed.cols;
            }
            let placed = self.put(x + used, y, left, part.text.chars(), part.role);
            used += placed.cols;
            if !placed.whole {
                return used;
            }
        }
        used
    }

    /// Places `parts` against the right end of `x..x + width` when they fit, else
    /// as [`Paint::parts`] does; the column they start in.
    fn right(&mut self, x: u16, y: u16, width: u16, parts: &[Part<'_>]) -> u16 {
        let at = self.fit(parts, width).map_or(x, |cols| x + width - cols);
        self.parts(at, y, x + width - at, parts);
        at
    }

    /// Places `row` of art from `x`, each character in the role `role` gives it.
    fn art(&mut self, x: u16, y: u16, row: &str, role: fn(usize, usize, char) -> Role) {
        let of = row.chars().count();
        for (at, (i, c)) in (x..).zip(row.chars().enumerate()) {
            self.put(at, y, 1, once(c), role(i, of, c));
        }
    }

    /// The column the banner's text starts in when it is placed whole in `room`
    /// columns of the row, centred when its bytes allow.
    fn banner_x(&mut self, text: &str, room: u16) -> Option<u16> {
        let w = self.buf.area.width;
        let cols = self.cols(text.chars(), room)?;
        let centred = (w - cols) / 2;
        Some(if self.cols(text.chars(), w - centred).is_some() {
            centred
        } else {
            (w - room) / 2
        })
    }

    fn banner(&mut self, spec: &BannerSpec, x: u16, y: u16) {
        let style = self.look.banner(spec.color);
        let w = self.buf.area.width;
        self.buf.set_style(Rect::new(0, y, w, 1), style);
        let placed = self.put_styled(x, y, w, spec.text.chars(), style);
        debug_assert!(placed.whole);
    }

    fn too_small(&mut self, banner: Option<&BannerSpec>) {
        let Rect {
            width: w,
            height: h,
            ..
        } = self.buf.area;
        if let Some(spec) = banner.filter(|_| h >= 3) {
            if let Some(x) = self.banner_x(&spec.text, w) {
                self.banner(spec, x, 0);
                self.banner(spec, x, h - 1);
            }
        }
        let x = self
            .cols(TOO_SMALL.chars(), w)
            .map_or(0, |cols| (w - cols) / 2);
        self.put(x, (h - 1) / 2, w, TOO_SMALL.chars(), Role::Text);
    }

    fn frame(&mut self, area: Rect, role: Role) {
        let (tl, tr, bl, br) = if self.look.console {
            ('┌', '┐', '└', '┘')
        } else {
            ('╭', '╮', '╰', '╯')
        };
        let Rect {
            x,
            y,
            width,
            height,
        } = area;
        let across = usize::from(width - 2);
        let edge = |l, r| once(l).chain(repeat_n('─', across)).chain(once(r));
        for row in y..y + height {
            self.put(x, row, 1, once('│'), role);
            self.put(x + width - 1, row, 1, once('│'), role);
        }
        self.put(x, y, width, edge(tl, tr), role);
        self.put(x, y + height - 1, width, edge(bl, br), role);
    }

    /// The newest open task, and how many more there are.
    fn task_line(&mut self, x: u16, y: u16, width: u16, summary: &Summary) {
        let Some(task) = summary.newest else {
            return;
        };
        let glyph = if task.running {
            self.look.spinner(spin(summary.at_ms))
        } else {
            self.look.glyph(Glyph::Idle)
        };
        let words = task_words(&task);
        let more = match summary.counts {
            Some(counts) if counts.tasks > 1 => format!(" · {} more", counts.tasks - 1),
            Some(_) | None => String::new(),
        };
        let parts = [
            Part::new(glyph, Role::Accent),
            Part::new(" ", Role::Text),
            Part::new(&words, Role::Text),
            Part::new(&more, Role::Dim),
        ];
        self.parts(x, y, width, &parts);
    }

    /// The menu's first `items`, and on its bottom border how many `more` there are.
    fn menu(&mut self, x: u16, y: u16, width: u16, items: &[MenuItem], more: usize) {
        let height = u16::try_from(items.len()).unwrap_or(0) + 2;
        self.frame(Rect::new(x, y, width, height), Role::Accent);
        let inner = width - 4;
        self.parts(x + 2, y, inner, &[Part::new(" Commands ", Role::Accent)]);
        if more > 0 {
            let more = format!(" {more} more ");
            self.right(x + 2, y + height - 1, inner, &[Part::new(&more, Role::Dim)]);
        }
        let names = inner / 2;
        let name_cols = items
            .iter()
            .map(|item| self.cols(item.name.chars(), names).unwrap_or(names))
            .max()
            .unwrap_or(0);
        for (row, item) in (y + 1..).zip(items) {
            self.parts(
                x + 2,
                row,
                name_cols,
                &[Part::new(&item.name, Role::Accent)],
            );
            let help = x + 2 + name_cols + 2;
            self.parts(
                help,
                row,
                inner - name_cols - 2,
                &[Part::new(&item.help, Role::Text)],
            );
        }
    }

    /// The input box from row `y`; where the cursor shows.
    fn input(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        editor: &Editor,
        rows: &[Row],
        shown: usize,
    ) -> Position {
        let height = u16::try_from(shown).unwrap_or(0) + 2;
        self.frame(Rect::new(x, y, width, height), Role::Agent);
        let text = editor.text();
        let cursor = editor.cursor();
        let text_x = x + 4;
        let cols = width - 6;
        let mut at = rows
            .iter()
            .rposition(|r| r.source() < cursor || r.source() == cursor && !r.mid_piece())
            .unwrap_or(0);
        let mut held = false;
        if let Some(row) = rows.get(at) {
            draw_text(text, row, &mut |source, _| {
                held = source >= cursor;
                if held {
                    Flow::Stop
                } else {
                    Flow::More
                }
            });
        }
        let on_line_break = text.get(cursor..).is_some_and(|t| t.starts_with('\n'));
        if !held && !on_line_break && at + 1 < rows.len() {
            at += 1;
        }
        let first = at.saturating_sub(shown - 1);
        let mut cursor_at = Position::default();
        for (k, row) in rows.iter().enumerate().skip(first).take(shown) {
            let row_y = y + 1 + u16::try_from(k - first).unwrap_or(0);
            if k == 0 {
                self.put(
                    x + 2,
                    row_y,
                    2,
                    self.look.glyph(Glyph::Prompt).chars(),
                    Role::Agent,
                );
            }
            let mut piece = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
            let mut before = 0;
            draw_text(text, row, &mut |source, c| {
                let flow = push(self.line, c, &mut piece, cols);
                if source < cursor {
                    before = self.line.len();
                }
                flow
            });
            if k == at {
                cursor_at = Position {
                    x: text_x + cols_before(self.line.as_str(), before, cols),
                    y: row_y,
                };
            }
            let placed = place_row(
                self.buf,
                text_x,
                row_y,
                cols,
                self.line.as_str(),
                self.look.style(Role::Text),
            );
            debug_assert!(placed.whole);
            self.line.clear();
        }
        if text.is_empty() {
            self.put(
                text_x,
                y + 1,
                cols,
                "What are we working on?".chars(),
                Role::Dim,
            );
        }
        cursor_at
    }

    fn bottom_row(&mut self, y: u16, facts: &Facts, following: bool, waiting: Option<Part<'_>>) {
        let w = self.buf.area.width;
        self.buf
            .set_style(Rect::new(0, y, w, 1), self.look.style(Role::Surface));
        let full = w >= FULL_COLS;
        let mut keys = vec![
            Part::new("Enter", Role::Accent),
            Part::new(" send", Role::Dim),
        ];
        if full {
            keys.extend([
                Part::new("  Ctrl-J", Role::Accent),
                Part::new(" new line", Role::Dim),
            ]);
        }
        keys.extend(if following {
            [
                Part::new("  /", Role::Accent),
                Part::new(" commands", Role::Dim),
            ]
        } else {
            [
                Part::new("  End", Role::Accent),
                Part::new(" newest", Role::Dim),
            ]
        });
        let right = match waiting {
            Some(pill) => vec![pill],
            None => keys,
        };
        let at = self.right(0, y, w - 1, &right);
        let more = facts
            .binds
            .len()
            .checked_sub(1)
            .filter(|n| *n > 0)
            .map(|n| format!(" +{n}"))
            .unwrap_or_default();
        let room = at.saturating_sub(1);
        let pill = [
            Part::new(" TASK ", Role::AgentPill),
            Part::new(self.look.glyph(Glyph::Arrow), Role::AgentPill),
            Part::new(" ", Role::AgentPill),
            Part::new(&facts.agent, Role::AgentPill),
            Part::new(" ", Role::AgentPill),
        ];
        let mut used = self.parts(0, y, room, &pill);
        if !full || self.fit(&pill, room).is_none() {
            return;
        }
        let binds = facts.binds.first().map(|first| {
            [
                Part::new("  binds ", Role::Dim),
                Part::new(first, Role::Surface),
                Part::new(&more, Role::Dim),
            ]
        });
        let binds_cols = binds
            .as_ref()
            .map_or(Some(0), |binds| self.fit(binds, room - used));
        if let Some(cols) = binds_cols.filter(|_| !facts.directory.is_empty()) {
            let directory = [
                Part::new("  ", Role::Surface),
                Part::new(&facts.directory, Role::Surface),
            ];
            let left = room - used - cols;
            if left > 2 {
                used += self.parts(used, y, left, &directory);
            }
        }
        if let Some(binds) = &binds {
            self.parts(used, y, room - used, binds);
        }
    }

    /// The conversation from `top` in `area`, each entry's text in `width` columns
    /// after its mark; whether the page's last row is in it.
    fn conversation(
        &mut self,
        page: &mut Page,
        mut pos: Pos,
        area: Rect,
        width: u16,
        rows: &mut Vec<Row>,
        runs: &mut Runs,
    ) -> bool {
        let mark_x = area.x + 1;
        let x = mark_x + GUTTER;
        let end = area.y + area.height;
        let mut y = area.y;
        let mut piece = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
        loop {
            let item = pos.item;
            let lead = page.lead(item);
            let lead_rows = lead.rows();
            for row in pos.row..lead_rows {
                if y == end {
                    return false;
                }
                if lead.head && row + 1 == lead_rows {
                    self.put(mark_x, y, 5, " you ".chars(), Role::AccentPill);
                }
                y += 1;
            }
            let body = page.store.body(item);
            let from = pos.row.saturating_sub(lead_rows);
            let total = page.item_rows(item, width);
            let take = total.saturating_sub(from).min(u32::from(end - y));
            page.rows_of(item, width, from..from + take, rows);
            for (k, row) in (from..).zip(rows.iter()) {
                let (glyph, mark, role) = self.mark(body.as_ref(), k);
                self.put(mark_x, y, GUTTER, glyph.chars(), mark);
                page.draw(item, row, &mut |c| push(self.line, c, &mut piece, width));
                let placed = place_row(
                    self.buf,
                    x,
                    y,
                    width,
                    self.line.as_str(),
                    self.look.style(role),
                );
                self.line.clear();
                if item != EntryId::DROPPED_NOTICE {
                    runs.push(item, k, placed.whole);
                }
                y += 1;
            }
            if from + take < total {
                return false;
            }
            match page.next_item(item) {
                Some(next) => pos = Pos { item: next, row: 0 },
                None => return true,
            }
        }
    }

    /// The mark row `row` of an entry carries in the gutter, its role, and the role of its text.
    fn mark(&self, body: Option<&Body>, row: u32) -> (&'static str, Role, Role) {
        let glyph = |glyph| self.look.glyph(glyph);
        match body {
            Some(Body::Request { .. }) => (glyph(Glyph::Request), Role::Accent, Role::Text),
            Some(Body::Report { .. } | Body::Closed { .. }) => {
                let text = if row == 0 {
                    Role::AgentStrong
                } else {
                    Role::Text
                };
                (glyph(Glyph::ReportBar), Role::Agent, text)
            }
            Some(Body::Notice(_) | Body::Note) | None if row > 0 => ("", Role::Text, Role::Text),
            Some(Body::Notice(notice)) if warns(notice) => {
                (glyph(Glyph::Warning), Role::Warn, Role::Text)
            }
            Some(Body::Notice(_) | Body::Note) | None => {
                (glyph(Glyph::Note), Role::Dim, Role::Text)
            }
        }
    }

    /// The count of entries not yet seen below a held view, centred in `x..x + width`.
    fn new_below(&mut self, x: u16, y: u16, width: u16, new: u32) {
        let text = format!(" {}{new} new · End to jump ", self.look.glyph(Glyph::Down));
        let cols = self.cols(text.chars(), width).unwrap_or(width);
        self.put(
            x + (width - cols) / 2,
            y,
            cols,
            text.chars(),
            Role::WarnPill,
        );
    }

    /// The track down the right of `area`, with a thumb where the top entry is in the page.
    fn scroll_column(&mut self, page: &Page, following: bool, top: Pos, area: Rect) {
        let x = area.x + area.width - 1;
        let last_row = u64::from(area.height - 1);
        let number = |id: EntryId| match page.store.first() {
            Some(first) if id == EntryId::DROPPED_NOTICE => first.get().saturating_sub(1),
            _ => id.get(),
        };
        let first = page.first_item().map_or(0, number);
        let last = page.last_item().map_or(0, number);
        let thumb = if following {
            last_row
        } else {
            (number(top.item) - first) * last_row / (last - first).max(1)
        };
        for (k, y) in (0u64..).zip(area.y..area.y + area.height) {
            let (glyph, role) = if k == thumb {
                (Glyph::Thumb, Role::Dim)
            } else {
                (Glyph::Track, Role::Line)
            };
            self.put(x, y, 1, self.look.glyph(glyph).chars(), role);
        }
    }

    /// The lightstick, the logo when there is room, the tagline and the hints.
    fn first_screen(&mut self, area: Rect, agent: &str) {
        let hints = [
            ("type", ["ask ", agent, " for something; it becomes a task"]),
            ("/", ["commands", "", ""]),
            ("/bye", ["leave; tasks keep running", "", ""]),
        ];
        let stick = if self.look.console {
            CONSOLE_STICK
        } else {
            STICK
        };
        let end = area.x + area.width;
        if area.width < FULL_COLS || area.height < FULL_FIRST_ROWS {
            let cols = SMALL_FIRST_COLS.min(area.width);
            let x = area.x + (area.width - cols) / 2;
            let y = area.y + area.height.saturating_sub(6) / 2;
            let text_x = x + STICK_COLS + 3;
            for (k, art) in (0..area.height.min(6)).zip(stick) {
                self.art(x, y + k, art, if k < 4 { head } else { stem });
                match k {
                    1 => {
                        self.parts(
                            text_x,
                            y + k,
                            end - text_x,
                            &[Part::new(TAGLINE, Role::Text)],
                        );
                    }
                    3..=5 => self.hint(text_x, y + k, end - text_x, hints[usize::from(k - 3)]),
                    _ => {}
                }
            }
            return;
        }
        let x = area.x + (area.width - LARGE_COLS) / 2;
        let y = area.y + (area.height - 12) / 2;
        let text_x = area.x + (area.width - TAGLINE.len() as u16) / 2;
        for (k, (art, logo)) in (0..).zip(stick.iter().zip(LARGE_LOGO)) {
            self.art(x, y + k, art, if k < 4 { head } else { stem });
            self.art(x + STICK_COLS + 1, y + k, logo, gradient);
        }
        self.parts(
            text_x,
            y + 7,
            end - text_x,
            &[Part::new(TAGLINE, Role::Text)],
        );
        for (k, hint) in (9..).zip(hints) {
            self.hint(text_x, y + k, end - text_x, hint);
        }
    }

    fn hint(&mut self, x: u16, y: u16, width: u16, (key, words): (&str, [&str; 3])) {
        self.parts(x, y, HINT_COLS.min(width), &[Part::new(key, Role::Accent)]);
        let words = words.map(|text| Part::new(text, Role::Dim));
        self.parts(x + HINT_COLS, y, width.saturating_sub(HINT_COLS), &words);
    }
}

fn sparkle(c: char) -> bool {
    matches!(c, '✦' | '✧' | '•')
}

fn head(_: usize, _: usize, c: char) -> Role {
    if sparkle(c) {
        Role::AgentPill
    } else {
        Role::Agent
    }
}

fn stem(_: usize, _: usize, _: char) -> Role {
    Role::Accent
}

/// Pushes what `c` shows, a line break escaped too; `Stop` once the row is past
/// `width`'s bytes, so a row cut short is never whole.
fn push(line: &mut FixedText, c: char, piece: &mut [u8; DISPLAY_PIECE_MAX], width: u16) -> Flow {
    let shown = if c == '\n' {
        NEWLINE
    } else {
        display_piece(c, piece)
    };
    if line.len() > usize::from(width) * CELL_BYTES || line.push_str(shown).is_err() {
        return Flow::Stop;
    }
    Flow::More
}

/// The columns `text` takes placed whole in `width` columns, if it is.
fn whole(text: &str, width: u16) -> Option<u16> {
    let mut fill = Fill::default();
    let mut rest = text;
    while let Some(unit) = first_unit(rest) {
        if !fill.take(&unit, width, width) {
            return None;
        }
        rest = &rest[unit.text.len()..];
    }
    Some(fill.cols())
}

/// The columns of the units of `row` that end within its first `bytes`.
fn cols_before(row: &str, bytes: usize, width: u16) -> u16 {
    let mut fill = Fill::default();
    let mut at = 0;
    while let Some(unit) = first_unit(&row[at..]) {
        at += unit.text.len();
        if at > bytes || !fill.take(&unit, width, width) {
            break;
        }
    }
    fill.cols()
}

#[cfg(test)]
mod tests;
