use super::measure::{first_unit, Fill};
use super::place::{place_row, Placed, CUT};
use super::theme::{Glyph, Look, Role};
use super::{CELL_BYTES, MAX_COLS};
use crate::screen::editor::Editor;
use crate::screen::escape::{display_piece, DISPLAY_PIECE_MAX};
use crate::screen::markdown::Face;
use crate::screen::rows::{draw_text, text_rows, Page, Row};
use crate::screen::viewport::{Pos, Viewport};
use crate::screen::{Aimed, HeaderState, Listing, MenuItem, RowMark, Summary};
use crate::tasking::text::{header_state, warns};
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
/// The columns of an entry's mark, between the frame's edge and the text.
const GUTTER: u16 = 2;
const INPUT_ROWS_MAX: usize = 3;
const MENU_ROWS_MAX: usize = 11;
const LIST_ROWS_MAX: usize = 12;
const MENU_COLS: u16 = 62;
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
const HINT_COLS: u16 = 9;
/// The fewest columns a pill on the bottom row's right is shortened to before it is left out.
const SAID_COLS_MIN: u16 = 8;
const TOO_SHORT: &str = " the window is too short for the list ";

/// What the session knows of where it runs, read once at its start.
pub(crate) struct Facts {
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
    pub aim: &'a Aimed,
    pub listing: Option<&'a Listing>,
    /// The agents with reports behind `/inbox`, in list order.
    pub waiting: &'a [(String, u32)],
}

/// Draws the session's regions into a buffer, every string escaped and placed by
/// [`place_row`] through one row buffer.
pub(crate) struct View {
    look: Look,
    line: FixedText,
    drawing: Drawing,
    input: Vec<Row>,
    /// The editor's revision and the width `input` was made for.
    input_of: Option<(u64, u16)>,
    /// The rows of each entry the last frame placed whole, at text width
    /// `width`, in the page's view `view`.
    runs: Runs,
    width: u16,
    view: u32,
    #[cfg(test)]
    wraps: usize,
}

impl View {
    pub(crate) fn new(look: Look) -> View {
        View {
            look,
            line: FixedText::with_capacity(LINE_BYTES),
            drawing: Drawing::default(),
            input: Vec::new(),
            input_of: None,
            runs: Runs::default(),
            width: 0,
            view: 0,
            #[cfg(test)]
            wraps: 0,
        }
    }

    pub(crate) fn wear(&mut self, look: Look) {
        self.look = look;
    }

    /// Records in `page` the rows the last frame placed whole, once it is written.
    pub(crate) fn mark(&self, page: &mut Page) {
        if page.view() != self.view {
            return;
        }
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
        let input_cols = w - 6;
        let revision = (scene.editor.revision(), input_cols);
        if self.input_of != Some(revision) {
            text_rows(scene.editor.text(), input_cols, &mut self.input);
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
        let header = Header::new(summary, scene.waiting, self.look);
        let state = header.state();
        let counts = header.counts();
        let joined = if counts.is_empty() {
            state.to_vec()
        } else {
            [&state[..], &[Header::SEPARATOR], &counts[..]].concat()
        };
        let beside = w - BESIDE_LOGO - 1;
        let one_row = w >= FULL_COLS && paint.fit(&joined, beside).is_some();
        let state_own = !one_row && paint.fit(&state, beside).is_none();
        let counts_own = !one_row && paint.fit(&counts, beside).is_none();

        let mut spare = h - 2 * b - MIN_ROWS;
        let state_row = take(&mut spare, state_own);
        let counts_row = take(&mut spare, counts_own);
        // Narrower than their own row, the counts are whole or the news has no row.
        let held_shown = header.held_shown(&mut paint, w - 2);
        let news = header.news(held_shown);
        let news_beside = one_row && paint.fit(&news, beside).is_some();
        let news_row = take(&mut spare, !news_beside && !news.is_empty());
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
                let news = header.news_in(&mut paint, beside, held_shown);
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
        let news_own = header.news_in(&mut paint, w - 2, held_shown);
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
        let listing = scene.listing.filter(|_| scene.menu.is_empty());
        let wanted = match listing {
            Some(listing) => listing.rows.len().min(LIST_ROWS_MAX),
            None => scene.menu.len().min(MENU_ROWS_MAX),
        };
        let below = |tag: bool| {
            let mut spare = spare;
            let tag_row = take(&mut spare, tag);
            let items = if spare < 3 {
                0
            } else {
                wanted.min(usize::from(spare - 2))
            };
            let menu_rows = if items > 0 {
                u16::try_from(items).unwrap_or(0) + 2
            } else {
                0
            };
            let menu_top = input_top - menu_rows;
            let region_end = menu_top - u16::from(tag_row);
            (tag_row, items, menu_top, region_end)
        };
        let text_cols = w - 4;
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
        match listing {
            Some(listing) if items > 0 => {
                paint.list(0, menu_top, MENU_COLS.min(w), listing, items);
            }
            None if items > 0 => {
                let more = scene.menu.len() - items;
                paint.menu(0, menu_top, MENU_COLS.min(w), &scene.menu[..items], more);
            }
            _ => {}
        }
        let too_short = wanted > 0 && items == 0 && listing.is_some();
        let area = Rect::new(0, region, w, region_end - region);
        if let Some(top) = viewport.top(page) {
            self.width = text_cols;
            self.view = page.view();
            let ended = paint.conversation(
                page,
                top,
                area,
                text_cols,
                &mut self.drawing,
                &mut self.runs,
            );
            let new = new_below(page, viewport, Some(top), text_cols, area.height);
            if tag_row && new > 0 {
                paint.new_below(0, region_end, w, new);
            }
            let start = page.first_item().map(|item| Pos { item, row: 0 });
            let more = start.is_some_and(|first| page.next_item(first.item).is_some());
            if more && !(ended && start == Some(top)) {
                paint.scroll_column(page, viewport.following(), top, area);
            }
        } else if page.first_item().is_none() && scene.menu.is_empty() && items == 0 {
            paint.first_screen(area, scene.aim);
        }
        let sends = matches!(scene.aim, Aimed::Agent { sends: true, .. });
        let role = if sends { Role::Agent } else { Role::Accent };
        let typed = scene.editor.text();
        let name = match scene.aim {
            Aimed::Agent { .. } if typed.starts_with('@') => {
                typed.find(char::is_whitespace).unwrap_or(typed.len())
            }
            _ => 0,
        };
        let input = Input {
            editor: scene.editor,
            rows: &self.input,
            shown,
            name,
        };
        let cursor = paint.input(0, input_top, w, &input, role);
        let waiting = !(one_row || news_row) && header.waiting();
        let pill = if too_short {
            Some(Part::new(TOO_SHORT, Role::WarnPill))
        } else {
            waiting.then(|| header.waiting_pill())
        };
        let keys = Keys {
            following: viewport.following(),
            list: listing.is_some(),
        };
        paint.bottom_row(bottom, scene.facts, scene.aim, keys, pill);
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

/// An entry's rows in the frame, and the byte in the row buffer at which each
/// run of characters in one face ends, with that face.
#[derive(Default)]
struct Drawing {
    rows: Vec<Row>,
    faces: Vec<(usize, Face)>,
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

/// What the input box draws.
#[derive(Clone, Copy)]
struct Input<'a> {
    editor: &'a Editor,
    rows: &'a [Row],
    shown: usize,
    /// The bytes of the `@name` that aims at a listed agent.
    name: usize,
}

/// What the bottom row's keys depend on.
#[derive(Clone, Copy)]
struct Keys {
    following: bool,
    /// A list is open, drawn or not.
    list: bool,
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
    agents: Option<(String, &'static str)>,
    tasks: Option<(String, &'static str)>,
    held: String,
    /// Reports at the kernel: the tag, then the agents named one by one, then counted.
    inbox: Option<(String, [String; 2])>,
    /// What waits here, then named shortly with the held tasks, then without them;
    /// the second set never names the held tasks, for when the counts show them.
    local: [[String; 3]; 2],
    /// Only `nothing waiting` is to be said.
    quiet: bool,
    waiting: String,
}

/// The news's forms, longest first: how the reports at the kernel are named
/// (by agent, counted, not at all), and which of the local forms follows.
const FORMS: [(usize, usize); 5] = [(0, 0), (1, 0), (1, 1), (2, 1), (2, 2)];

impl Header {
    const SEPARATOR: Part<'static> = Part {
        text: " │ ",
        role: Role::Line,
    };

    fn new(summary: &Summary, waiting: &[(String, u32)], look: Look) -> Header {
        let held = summary.held;
        let reports = summary.reports_waiting;
        let mut news = Vec::new();
        if reports > 0 {
            news.push(format!(
                "{} waiting for room: scroll down to read on",
                plural(reports, "report")
            ));
        }
        if summary.notice_waiting {
            news.push("a notice is waiting: scroll down to read on".to_string());
        }
        let unheld = news.join(" · ");
        if held > 0 {
            news.push(format!("{} on hold", plural(held, "task")));
        }
        let room = match (reports, summary.notice_waiting) {
            (0, false) => String::new(),
            (0, true) => "a notice is waiting".to_string(),
            (n, false) => format!("{} waiting", plural(n, "report")),
            (n, true) => format!("{}, a notice waiting", plural(n, "report")),
        };
        let on_hold = (held > 0).then(|| format!("{} on hold", plural(held, "task")));
        let brief = match (room.is_empty(), on_hold) {
            (true, on_hold) => [
                on_hold.clone().unwrap_or_default(),
                on_hold.unwrap_or_default(),
            ],
            (false, Some(on_hold)) => [format!("{room} · {on_hold}"), room.clone()],
            (false, None) => [room.clone(), room.clone()],
        };
        let [with_held, without] = brief;
        let inbox = (summary.inbox > 0).then(|| {
            let named: Vec<String> = waiting
                .iter()
                .filter(|(_, n)| *n > 0)
                .map(|(name, n)| format!("{name} {}", plural(*n as usize, "report")))
                .collect();
            let counted = format!("reports from {}", plural(named.len(), "agent"));
            (
                format!(" {} new ", summary.inbox),
                [named.join(" · "), counted],
            )
        });
        let waiting = if !room.is_empty() {
            format!(" {room} ")
        } else if summary.inbox > 0 {
            format!(" {}: /inbox ", plural(summary.inbox, "report"))
        } else {
            String::new()
        };
        let quiet = news.is_empty() && inbox.is_none();
        let count = |n: usize, one, many| (n.to_string(), if n == 1 { one } else { many });
        Header {
            look,
            state: summary.state,
            stale: summary.stale,
            agents: summary.agents.map(|n| count(n, " agent", " agents")),
            tasks: summary.tasks.map(|n| count(n, " task", " tasks")),
            held: if held > 0 {
                format!(" {held} held ")
            } else {
                String::new()
            },
            inbox,
            local: [
                [news.join(" · "), with_held, without.clone()],
                [unheld, without.clone(), without],
            ],
            quiet: quiet && summary.nothing_waiting && !summary.stale,
            waiting,
        }
    }

    fn state(&self) -> [Part<'_>; 3] {
        let (glyph, role, word) = match self.state {
            HeaderState::LoginEnded
            | HeaderState::Unreachable
            | HeaderState::Unreadable
            | HeaderState::Clock => (Glyph::LinkDown, Role::Bad, Role::Bad),
            HeaderState::Connecting => (Glyph::LinkUp, Role::Dim, Role::Dim),
            HeaderState::Connected => (Glyph::LinkUp, Role::Good, Role::Dim),
        };
        [
            Part::new(self.look.glyph(glyph), role),
            Part::new(" ", word),
            Part::new(header_state(self.state), word),
        ]
    }

    /// Empty when no count is known and no task is held.
    fn counts(&self) -> Vec<Part<'_>> {
        let mut parts = Vec::new();
        if let Some((n, word)) = &self.agents {
            parts.extend([Part::new(n, Role::Agent), Part::new(word, Role::Text)]);
        }
        if let Some((n, word)) = &self.tasks {
            if !parts.is_empty() {
                parts.push(Self::SEPARATOR);
            }
            parts.extend([Part::new(n, Role::Agent), Part::new(word, Role::Text)]);
        }
        if !self.held.is_empty() {
            if self.tasks.is_some() {
                parts.push(Part::new(" ", Role::Text));
            } else if !parts.is_empty() {
                parts.push(Self::SEPARATOR);
            }
            parts.push(Part::new(&self.held, Role::WarnPill));
        }
        if self.stale && !parts.is_empty() {
            parts.push(Part::new(" (last known)", Role::Dim));
        }
        parts
    }

    /// Whether the counts placed in `width` columns show the held tag whole.
    fn held_shown(&self, paint: &mut Paint<'_, '_>, width: u16) -> bool {
        let counts = self.counts();
        let Some(at) = counts.iter().position(|part| part.role == Role::WarnPill) else {
            return false;
        };
        paint.fit(&counts, width).is_some() || paint.fit(&counts[..=at], width - 1).is_some()
    }

    /// The news in form `form` of [`FORMS`]; empty when nothing is to be said.
    fn form(&self, (named, local): (usize, usize), held_shown: bool) -> Vec<Part<'_>> {
        let local = &self.local[usize::from(held_shown)][local];
        let Some((tag, words)) = &self.inbox else {
            return match (local.is_empty(), self.quiet) {
                (false, _) => vec![Part::new(local, Role::Warn)],
                (true, true) => vec![Part::new("nothing waiting", Role::Dim)],
                (true, false) => Vec::new(),
            };
        };
        let mut parts = vec![Part::new(tag, Role::WarnPill)];
        let words = words.get(named);
        if let Some(words) = words {
            parts.extend([Part::new(" ", Role::Text), Part::new(words, Role::Text)]);
        }
        if !local.is_empty() {
            let gap = if words.is_some() { " · " } else { " " };
            parts.extend([Part::new(gap, Role::Text), Part::new(local, Role::Warn)]);
        }
        parts.extend([
            Part::new("  ", Role::Text),
            Part::new("/inbox", Role::Accent),
        ]);
        parts
    }

    /// Empty when nothing is to be said.
    fn news(&self, held_shown: bool) -> Vec<Part<'_>> {
        self.form(FORMS[0], held_shown)
    }

    /// The news in the first of its forms that is whole in `width` columns, else its shortest.
    fn news_in(&self, paint: &mut Paint<'_, '_>, width: u16, held_shown: bool) -> Vec<Part<'_>> {
        let mut forms = FORMS
            .into_iter()
            .map(|form| self.form(form, held_shown))
            .peekable();
        while let Some(form) = forms.next() {
            if forms.peek().is_none() || paint.fit(&form, width).is_some() {
                return form;
            }
        }
        Vec::new()
    }

    /// Reports or a notice wait for room, or reports at the kernel.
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

    /// The menu's first `items`, and on its bottom border how many `more` there are.
    fn menu(&mut self, x: u16, y: u16, width: u16, items: &[MenuItem], more: usize) {
        let height = u16::try_from(items.len()).unwrap_or(0) + 2;
        self.frame(Rect::new(x, y, width, height), Role::Accent);
        let inner = width - 4;
        self.parts(x + 2, y, inner, &[Part::new(" Commands ", Role::Accent)]);
        let bottom = y + height - 1;
        let count = format!(" {more} more ");
        let mut border = vec![Part::new(" Tab completes ", Role::Dim)];
        if more > 0 {
            border.extend([Part::new("─", Role::Accent), Part::new(&count, Role::Dim)]);
        }
        self.right(x + 2, bottom, inner, &border);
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

    /// The list's first `rows` inner rows from row `y`, its last the count of
    /// the rows left out when they do not all fit.
    fn list(&mut self, x: u16, y: u16, width: u16, listing: &Listing, rows: usize) {
        let height = u16::try_from(rows).unwrap_or(0) + 2;
        self.frame(Rect::new(x, y, width, height), Role::Accent);
        let inner = width - 4;
        let title = format!(" {} ", listing.title);
        self.parts(x + 2, y, inner, &[Part::new(&title, Role::Accent)]);
        let cut = listing.rows.len() > rows;
        let whole = rows - usize::from(cut);
        for (row_y, row) in (y + 1..).zip(&listing.rows[..whole]) {
            let (glyph, mark, role) = match row.mark {
                Some(RowMark::Held) => (self.look.glyph(Glyph::Warning), Role::Warn, Role::Warn),
                Some(RowMark::Running(frame)) => (self.look.spinner(frame), Role::Good, Role::Good),
                Some(RowMark::Still) => (self.look.glyph(Glyph::Idle), Role::Dim, Role::Dim),
                None => ("", Role::Text, Role::Text),
            };
            let text_x = if row.mark.is_some() {
                self.put(x + 2, row_y, 2, glyph.chars(), mark);
                x + 4
            } else {
                x + 2
            };
            let left = x + 2 + inner - text_x;
            self.parts(text_x, row_y, left, &[Part::new(&row.text, role)]);
        }
        if cut {
            let more = format!("{} more{}", listing.rows.len() - whole, listing.more);
            let row_y = y + u16::try_from(rows).unwrap_or(0);
            self.parts(x + 2, row_y, inner, &[Part::new(&more, Role::Dim)]);
        }
    }

    /// The input box from row `y`, its frame in `role`; where the cursor shows.
    fn input(&mut self, x: u16, y: u16, width: u16, input: &Input<'_>, role: Role) -> Position {
        let Input {
            editor,
            rows,
            shown,
            name,
        } = *input;
        let height = u16::try_from(shown).unwrap_or(0) + 2;
        self.frame(Rect::new(x, y, width, height), role);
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
                    role,
                );
            }
            let mut piece = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
            let mut before = 0;
            let mut named = 0;
            draw_text(text, row, &mut |source, c| {
                let flow = push(self.line, c, &mut piece, cols);
                if source < cursor {
                    before = self.line.len();
                }
                if source < name {
                    named = self.line.len();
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
            let named = cols_before(self.line.as_str(), named, cols);
            self.buf.set_style(
                Rect::new(text_x, row_y, named, 1),
                self.look.style(Role::AgentStrong),
            );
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

    fn bottom_row(
        &mut self,
        y: u16,
        facts: &Facts,
        aim: &Aimed,
        keys: Keys,
        right: Option<Part<'_>>,
    ) {
        let w = self.buf.area.width;
        self.buf
            .set_style(Rect::new(0, y, w, 1), self.look.style(Role::Surface));
        let full = w >= FULL_COLS;
        let arrow = self.look.glyph(Glyph::Arrow);
        let standing;
        let pill: Vec<Part<'_>> = match aim {
            Aimed::Agent {
                name,
                standing: word,
                sends,
            } => {
                let role = if *sends {
                    Role::AgentPill
                } else {
                    Role::WarnPill
                };
                standing = word.map(|word| format!(" · {word}")).unwrap_or_default();
                [" TASK ", arrow, " ", name, &standing, " "]
                    .into_iter()
                    .map(|text| Part::new(text, role))
                    .collect()
            }
            Aimed::Nobody => vec![Part::new(" nobody addressed ", Role::AccentPill)],
            Aimed::All => [" TASK ", arrow, " all agents "]
                .into_iter()
                .map(|text| Part::new(text, Role::WarnPill))
                .collect(),
            Aimed::Command => vec![Part::new(" command ", Role::AccentPill)],
            Aimed::Unknown => [" TASK ", arrow, " ? "]
                .into_iter()
                .map(|text| Part::new(text, Role::WarnPill))
                .collect(),
        };
        let mut keys_shown = vec![
            Part::new("Enter", Role::Accent),
            Part::new(" send", Role::Dim),
        ];
        if full {
            keys_shown.extend([
                Part::new("  Ctrl-J", Role::Accent),
                Part::new(" new line", Role::Dim),
            ]);
        }
        let at_keys = [
            Part::new("  @", Role::Accent),
            Part::new(" agent", Role::Dim),
        ];
        let mut tail = Vec::new();
        if !keys.following {
            tail.extend([
                Part::new("  End", Role::Accent),
                Part::new(" newest", Role::Dim),
            ]);
        }
        if keys.list {
            tail.extend([
                Part::new("  Esc", Role::Accent),
                Part::new(" closes", Role::Dim),
            ]);
        } else if keys.following {
            tail.extend([
                Part::new("  /", Role::Accent),
                Part::new(" commands", Role::Dim),
            ]);
        }
        let spare = self
            .fit(&pill, w - 1)
            .map_or(0, |cols| (w - 1 - cols).saturating_sub(1));
        let at = match right {
            Some(said) if self.fit(&[said], spare).is_some() => {
                Some(self.right(0, y, w - 1, &[said]))
            }
            Some(said) if spare >= SAID_COLS_MIN => {
                self.parts(w - 1 - spare, y, spare, &[said]);
                Some(w - 1 - spare)
            }
            Some(_) => None,
            None => {
                let shown = [
                    [&keys_shown[..], &at_keys, &tail].concat(),
                    [&keys_shown[..], &tail].concat(),
                    keys_shown.clone(),
                ]
                .into_iter()
                .find(|keys| self.fit(keys, spare).is_some());
                shown.map(|keys| self.right(0, y, w - 1, &keys))
            }
        };
        let more = facts
            .binds
            .len()
            .checked_sub(1)
            .filter(|n| *n > 0)
            .map(|n| format!(" +{n}"))
            .unwrap_or_default();
        let room = at.map_or(w - 1, |at| at.saturating_sub(1));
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
        drawing: &mut Drawing,
        runs: &mut Runs,
    ) -> bool {
        let Drawing { rows, faces } = drawing;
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
                    if let Some((name, add)) = page.to(item) {
                        let number = add.map(|n| format!(" #{n}")).unwrap_or_default();
                        let to = [
                            Part::new(self.look.glyph(Glyph::Arrow), Role::AgentStrong),
                            Part::new(" ", Role::AgentStrong),
                            Part::new(name, Role::AgentStrong),
                            Part::new(&number, Role::AgentStrong),
                        ];
                        let x = mark_x + 6;
                        self.parts(x, y, area.x + area.width - 1 - x, &to);
                    }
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
                let cols = page.prefix(item, row, &mut |face, c| {
                    push_faced(self.line, faces, c, face, &mut piece, width)
                });
                let prefix = self.faced(x, y, cols, faces, role);
                let (text_x, text_cols) = (x + cols, width.saturating_sub(cols));
                page.draw(item, row, &mut |face, c| {
                    push_faced(self.line, faces, c, face, &mut piece, text_cols)
                });
                let placed = self.faced(text_x, y, text_cols, faces, role);
                if page.ground(item, row) {
                    let surface = self.look.style(Role::Surface).bg;
                    let ground = Style {
                        bg: surface,
                        ..Style::new()
                    };
                    self.buf
                        .set_style(Rect::new(text_x, y, text_cols, 1), ground);
                }
                if item != EntryId::DROPPED_NOTICE {
                    runs.push(item, k, prefix.whole && placed.whole);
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

    /// Places the row buffer from (`x`, `y`) in `width` columns in `role`,
    /// each run noted in `faces` in its face over it, and empties both.
    fn faced(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        faces: &mut Vec<(usize, Face)>,
        role: Role,
    ) -> Placed {
        let text = self.line.as_str();
        let placed = place_row(self.buf, x, y, width, text, self.look.style(role));
        let edge = self.buf.area.right().saturating_sub(x);
        let (mut fill, mut at, mut start) = (Fill::default(), 0, 0);
        for &(end, face) in faces.iter() {
            while at < end {
                let Some(unit) = first_unit(&text[at..]).filter(|u| fill.take(u, width, edge))
                else {
                    break;
                };
                at += unit.text.len();
            }
            let cols = fill.cols();
            let area = Rect::new(x + start, y, cols - start, 1);
            self.buf.set_style(area, self.look.face(face, role));
            start = cols;
        }
        self.line.clear();
        faces.clear();
        placed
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
    fn first_screen(&mut self, area: Rect, aim: &Aimed) {
        let hints = match aim {
            Aimed::Agent { name, .. } => [
                ("type", ["a task for ", name.as_str(), ""]),
                ("@name", ["one task for another agent", "", ""]),
                ("/", ["commands", "", ""]),
            ],
            Aimed::Nobody | Aimed::Unknown | Aimed::All | Aimed::Command => [
                ("@name", ["address an agent", "", ""]),
                ("/agents", ["the agents you can task", "", ""]),
                ("/", ["commands", "", ""]),
            ],
        };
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
        Role::Glint
    } else {
        Role::Logo(5)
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

/// Pushes what `c` shows as [`push`] does, noting where it ends and its `face`.
fn push_faced(
    line: &mut FixedText,
    faces: &mut Vec<(usize, Face)>,
    c: char,
    face: Face,
    piece: &mut [u8; DISPLAY_PIECE_MAX],
    width: u16,
) -> Flow {
    let flow = push(line, c, piece, width);
    if flow == Flow::More {
        match faces.last_mut() {
            Some((end, last)) if *last == face => *end = line.len(),
            _ => faces.push((line.len(), face)),
        }
    }
    flow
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
