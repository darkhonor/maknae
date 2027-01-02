use super::keys::Key;
use super::rows::Page;
use maknae_client::EntryId;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Pos {
    pub item: EntryId,
    pub row: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scroll {
    Up(u32),
    Down(u32),
    PageUp,
    PageDown,
    Top,
    Bottom,
}

/// Where a hold is kept, counted from the held item's first text row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum At {
    /// So many of Maknae's rows above it.
    Lead(u32),
    Text(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Hold {
    item: EntryId,
    at: At,
}

/// The hold [`Viewport::keep`] left, at `width`, and the place it came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Kept {
    hold: Hold,
    place: usize,
    width: u16,
}

/// Where the conversation region looks: following the newest row, or held at a
/// row while new output arrives below it.
#[derive(Debug, Default)]
pub struct Viewport {
    anchor: Option<Hold>,
    /// The hold [`Viewport::top`] let go of for a frame not yet known shown.
    released: Option<Hold>,
    kept: Option<Kept>,
    width: u16,
    height: u16,
}

impl Viewport {
    pub fn new() -> Self {
        Self::default()
    }

    /// The size of the region the next [`Viewport::top`] and scrolls work in.
    pub(crate) fn fit(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
    }

    pub(crate) fn following(&self) -> bool {
        self.anchor.is_none()
    }

    /// Scrolls for the conversation keys of §7; false for any other key.
    pub fn key(&mut self, conv: &mut Page, key: &Key) -> bool {
        let by = match key {
            Key::Up => Scroll::Up(1),
            Key::Down => Scroll::Down(1),
            Key::PageUp => Scroll::PageUp,
            Key::PageDown => Scroll::PageDown,
            Key::Home => Scroll::Top,
            Key::End => Scroll::Bottom,
            _ => return false,
        };
        self.scroll(conv, by);
        true
    }

    /// Scrolls by rows of the region last fitted. A held view scrolled down
    /// stays held, at most at the last page, until [`Viewport::top`] finds
    /// the rest fits the region drawn.
    pub fn scroll(&mut self, conv: &mut Page, by: Scroll) {
        let (rows, height) = (self.rows(), u32::from(self.height));
        let keep = self.anchor.is_some() && matches!(by, Scroll::Down(_) | Scroll::PageDown);
        let to = match by {
            Scroll::Bottom => None,
            Scroll::Top => conv.first_item().map(|item| Pos { item, row: 0 }),
            _ if height == 0 => {
                self.released = None;
                return;
            }
            Scroll::Up(n) => self.top(conv).map(|top| rows.up(conv, top, n)),
            Scroll::PageUp => self.top(conv).map(|top| rows.up(conv, top, height)),
            Scroll::Down(n) => self.down(conv, n),
            Scroll::PageDown => self.down(conv, height),
        };
        self.released = None;
        self.kept = None;
        self.anchor = to
            .filter(|pos| keep || rows.overflows(conv, *pos, height))
            .map(|pos| rows.hold(conv, pos));
    }

    fn down(&mut self, conv: &mut Page, n: u32) -> Option<Pos> {
        let rows = self.rows();
        let top = self.top(conv)?;
        let to = rows.down(conv, top, n);
        if rows.overflows(conv, to, u32::from(self.height)) {
            Some(to)
        } else {
            self.bottom(conv)
        }
    }

    /// The first row on screen: the held row, still valid, or the one that
    /// shows the newest row last.
    pub(crate) fn top(&mut self, conv: &mut Page) -> Option<Pos> {
        let (rows, height) = (self.rows(), u32::from(self.height));
        if let Some(hold) = self.anchor {
            let pos = if conv.has_item(hold.item) {
                rows.pos(conv, hold)
            } else {
                Pos {
                    item: conv.first_item()?,
                    row: 0,
                }
            };
            if rows.overflows(conv, pos, height) {
                self.anchor = Some(rows.hold(conv, pos));
                return Some(pos);
            }
            self.released = self.anchor.take();
        }
        self.bottom(conv)
    }

    /// Runs `change` on the page and keeps a hold on the same text. The place
    /// taken is used again while the hold stays where it put it, or, once the
    /// hold was let go of, while that row is on screen, until a scroll: so
    /// switching back and forth never drifts, whatever frames came between.
    pub(crate) fn keep(&mut self, conv: &mut Page, change: impl FnOnce(&mut Page)) {
        let view = conv.view();
        let held = match (self.anchor, self.kept) {
            (Some(hold), Some(kept)) if kept.hold == hold && kept.width == self.width => {
                Some((hold, kept.place))
            }
            (Some(hold), _) => Some((
                hold,
                match hold.at {
                    At::Text(row) => conv.place(hold.item, self.width, row),
                    At::Lead(_) => 0,
                },
            )),
            (None, Some(kept)) => self
                .on_screen(conv, kept.hold, kept.place)
                .then_some((kept.hold, kept.place)),
            (None, None) => None,
        };
        change(conv);
        if conv.view() == view {
            return;
        }
        self.released = None;
        self.kept = held.map(|(hold, place)| {
            let hold = self.moved(conv, hold, place);
            self.anchor = Some(hold);
            Kept {
                hold,
                place,
                width: self.width,
            }
        });
    }

    /// `hold` on the row that now has `place`.
    fn moved(&self, conv: &mut Page, hold: Hold, place: usize) -> Hold {
        let at = match hold.at {
            At::Text(_) => At::Text(conv.row_at(hold.item, self.width, place)),
            At::Lead(n) => At::Lead(n),
        };
        Hold { at, ..hold }
    }

    /// Whether a following view shows the row of `hold` that has `place`.
    fn on_screen(&self, conv: &mut Page, hold: Hold, place: usize) -> bool {
        if !conv.has_item(hold.item) {
            return false;
        }
        let rows = self.rows();
        let hold = self.moved(conv, hold, place);
        let pos = rows.pos(conv, hold);
        !rows.overflows(conv, pos, u32::from(self.height))
    }

    /// The frame drawn was shown as drawn: a hold it let go of is gone.
    pub(crate) fn shown(&mut self) {
        self.released = None;
    }

    /// The frame drawn was not known shown: a hold it let go of, and no scroll
    /// since, is taken again for the next frame to decide.
    pub(crate) fn not_shown(&mut self) {
        self.anchor = self.anchor.or(self.released.take());
    }

    /// The first row of the last page.
    fn bottom(&self, conv: &mut Page) -> Option<Pos> {
        let rows = self.rows();
        let last = conv.last_item()?;
        let bottom = Pos {
            item: last,
            row: rows.shown(conv, last).saturating_sub(1),
        };
        Some(rows.up(conv, bottom, u32::from(self.height).saturating_sub(1)))
    }

    fn rows(&self) -> Rows {
        Rows { width: self.width }
    }
}

/// How an item's rows are counted: Maknae's own, then its text rows at `width`.
#[derive(Clone, Copy)]
struct Rows {
    width: u16,
}

impl Rows {
    fn shown(self, conv: &mut Page, item: EntryId) -> u32 {
        conv.lead(item).rows() + conv.item_rows(item, self.width)
    }

    /// The row `hold` keeps, as the item now shows.
    fn pos(self, conv: &mut Page, hold: Hold) -> Pos {
        let lead = conv.lead(hold.item).rows();
        let row = match hold.at {
            At::Lead(n) => lead - n.min(lead),
            At::Text(r) => lead + r.min(conv.item_rows(hold.item, self.width).saturating_sub(1)),
        };
        Pos {
            item: hold.item,
            row,
        }
    }

    fn hold(self, conv: &Page, pos: Pos) -> Hold {
        let lead = conv.lead(pos.item).rows();
        let at = match pos.row.checked_sub(lead) {
            Some(row) => At::Text(row),
            None => At::Lead(lead - pos.row),
        };
        Hold { item: pos.item, at }
    }

    fn up(self, conv: &mut Page, mut pos: Pos, mut n: u32) -> Pos {
        loop {
            if n <= pos.row {
                pos.row -= n;
                return pos;
            }
            n -= pos.row + 1;
            match conv.prev_item(pos.item) {
                Some(prev) => {
                    pos = Pos {
                        item: prev,
                        row: self.shown(conv, prev).saturating_sub(1),
                    };
                }
                None => {
                    pos.row = 0;
                    return pos;
                }
            }
        }
    }

    fn down(self, conv: &mut Page, mut pos: Pos, mut n: u32) -> Pos {
        loop {
            let rows = self.shown(conv, pos.item);
            if pos.row + n < rows {
                pos.row += n;
                return pos;
            }
            n -= rows - pos.row;
            match conv.next_item(pos.item) {
                Some(next) => pos = Pos { item: next, row: 0 },
                None => {
                    pos.row = rows.saturating_sub(1);
                    return pos;
                }
            }
        }
    }

    /// Whether more than `height` rows run from `pos` to the end.
    fn overflows(self, conv: &mut Page, pos: Pos, height: u32) -> bool {
        let mut count = self.shown(conv, pos.item).saturating_sub(pos.row);
        let mut item = pos.item;
        while count <= height {
            match conv.next_item(item) {
                Some(next) => {
                    count += self.shown(conv, next);
                    item = next;
                }
                None => return false,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::rows::{push_report, push_request, EARLIER_OUTPUT_DROPPED};
    use crate::tasking::text::Words;
    use maknae_client::{Conversation, Flow};

    fn page(conv: Conversation) -> Page {
        Page::new(conv, Words::new("hobi"))
    }

    fn lines(n: usize) -> Page {
        let mut conv = page(Conversation::new(1 << 20, 4096));
        for i in 0..n {
            conv.store.push_note(&format!("line {i}")).unwrap();
        }
        conv
    }

    fn fitted(width: u16, height: u16) -> Viewport {
        let mut viewport = Viewport::new();
        viewport.fit(width, height);
        viewport
    }

    /// The rows the region shows, from [`Viewport::top`] down.
    fn region(viewport: &mut Viewport, conv: &mut Page) -> Vec<String> {
        let (width, height) = (viewport.width, usize::from(viewport.height));
        let mut shown = Vec::new();
        let Some(mut pos) = viewport.top(conv) else {
            return shown;
        };
        let mut rows = Vec::new();
        loop {
            conv.rows_of(pos.item, width, pos.row..u32::MAX, &mut rows);
            for row in &rows {
                if shown.len() == height {
                    return shown;
                }
                let mut text = String::new();
                conv.draw(pos.item, row, &mut |_, c| {
                    text.push(c);
                    Flow::More
                });
                shown.push(text);
            }
            match conv.next_item(pos.item) {
                Some(next) => pos = Pos { item: next, row: 0 },
                None => return shown,
            }
        }
    }

    #[test]
    fn scrolling_down_to_the_end_resumes_following() {
        let mut conv = lines(30);
        let mut v = fitted(40, 8);
        v.scroll(&mut conv, Scroll::Up(2));
        v.scroll(&mut conv, Scroll::Down(1));
        assert!(!v.following());
        v.scroll(&mut conv, Scroll::Down(1));
        v.top(&mut conv);
        assert!(v.following());
        v.scroll(&mut conv, Scroll::Down(1));
        assert!(v.following());
        v.scroll(&mut conv, Scroll::Top);
        assert!(!v.following());
        v.scroll(&mut conv, Scroll::Up(4));
        assert_eq!(region(&mut v, &mut conv)[0], "line 0");
        let mut short = lines(2);
        let mut v = fitted(40, 8);
        v.scroll(&mut short, Scroll::Up(1));
        v.scroll(&mut short, Scroll::Top);
        assert!(v.following());
    }

    #[test]
    fn paging_down_past_the_end_holds_the_last_page_for_the_next_region() {
        let mut conv = lines(30);
        let mut v = fitted(40, 8);
        v.scroll(&mut conv, Scroll::Up(5));
        assert_eq!(region(&mut v, &mut conv)[0], "line 17");
        v.scroll(&mut conv, Scroll::PageDown);
        v.scroll(&mut conv, Scroll::PageDown);
        assert!(!v.following());
        v.fit(40, 4);
        assert_eq!(
            region(&mut v, &mut conv),
            ["line 22", "line 23", "line 24", "line 25"]
        );
        v.scroll(&mut conv, Scroll::PageDown);
        assert_eq!(region(&mut v, &mut conv)[0], "line 26");
        assert!(v.following());
    }

    #[test]
    fn the_scroll_keys_map_to_scrolls_and_others_are_left_alone() {
        let mut conv = lines(60);
        let mut v = fitted(40, 8);
        for key in [Key::Up, Key::PageUp, Key::Home, Key::PageDown, Key::Down] {
            assert!(v.key(&mut conv, &key), "{key:?}");
        }
        assert!(!v.key(&mut conv, &Key::Left));
        assert!(!v.key(&mut conv, &Key::Char('k')));
        assert!(!v.following());
        assert_eq!(region(&mut v, &mut conv)[0], "line 9");
        assert!(v.key(&mut conv, &Key::End));
        assert!(v.following());
        v.key(&mut conv, &Key::Home);
        v.key(&mut conv, &Key::PageDown);
        assert_eq!(region(&mut v, &mut conv)[0], "line 8");
    }

    #[test]
    fn scrolling_before_any_frame_keeps_following() {
        let mut conv = lines(30);
        let mut v = Viewport::new();
        for by in [
            Scroll::Up(1),
            Scroll::PageUp,
            Scroll::Down(1),
            Scroll::PageDown,
        ] {
            v.scroll(&mut conv, by);
            assert!(v.following(), "{by:?}");
        }
        v.scroll(&mut conv, Scroll::Top);
        assert!(!v.following());
    }

    #[test]
    fn a_held_row_whose_entry_was_dropped_moves_to_the_oldest_row_left() {
        let mut conv = page(Conversation::new(64 * 3, 64));
        let ids: Vec<EntryId> = ["a", "b", "c"]
            .iter()
            .map(|t| conv.store.push_note(&t.repeat(64)).unwrap())
            .collect();
        conv.store.seen(ids[0], ids[2]);
        let mut v = fitted(40, 4);
        v.scroll(&mut conv, Scroll::Top);
        assert_eq!(region(&mut v, &mut conv)[0], "a".repeat(40));
        conv.store.push_note(&"d".repeat(64)).unwrap();
        assert!(!conv.has_item(ids[0]));
        assert_eq!(
            region(&mut v, &mut conv),
            [
                EARLIER_OUTPUT_DROPPED.to_string(),
                "b".repeat(40),
                "b".repeat(24),
                "c".repeat(40)
            ]
        );
        assert!(!v.following());
    }

    #[test]
    fn a_held_view_that_a_taller_window_shows_to_the_end_follows_again() {
        let mut conv = lines(30);
        let mut v = fitted(40, 8);
        v.scroll(&mut conv, Scroll::Up(2));
        v.top(&mut conv);
        assert!(!v.following());
        v.fit(40, 10);
        v.top(&mut conv);
        assert!(v.following());
        conv.store.push_note("fresh").unwrap();
        assert_eq!(region(&mut v, &mut conv)[9], "fresh");
    }

    #[test]
    fn an_up_scroll_that_ends_following_is_not_undone_by_a_frame_not_shown() {
        let mut conv = lines(30);
        let mut v = fitted(40, 8);
        v.scroll(&mut conv, Scroll::Up(2));
        v.top(&mut conv);
        assert!(!v.following());
        v.fit(40, 40);
        v.scroll(&mut conv, Scroll::Up(1));
        assert!(v.following());
        v.not_shown();
        assert!(v.following());
    }

    #[test]
    fn scrolling_down_from_inside_an_entry_crosses_into_the_next() {
        let mut conv = page(Conversation::new(1 << 20, 4096));
        for i in 0..10 {
            conv.store.push_note(&format!("a{i}\nb{i}\nc{i}")).unwrap();
        }
        let mut v = fitted(40, 10);
        v.scroll(&mut conv, Scroll::Up(10));
        assert_eq!(region(&mut v, &mut conv)[0], "b3");
        for _ in 0..2 {
            conv.store.push_note("x\ny\nz").unwrap();
        }
        assert_eq!(region(&mut v, &mut conv)[0], "b3");
        v.scroll(&mut conv, Scroll::Down(4));
        assert_eq!(region(&mut v, &mut conv)[0], "c4");
    }

    #[test]
    fn scrolling_passes_maknaes_rows_one_row_at_a_time() {
        let mut conv = lines(5);
        let report = push_report(&mut conv.store, "done");
        let request = push_request(&mut conv.store, "do it");
        conv.store.push_note("after").unwrap();
        let n4 = conv.prev_item(report).unwrap();
        let at = |item, row| Pos { item, row };
        let steps = |mut v: Viewport, conv: &mut Page, by: Scroll, n: usize| {
            v.fit(40, 3);
            let mut tops = vec![v.top(conv).unwrap()];
            for _ in 0..n {
                v.scroll(conv, by);
                tops.push(v.top(conv).unwrap());
            }
            (tops, v)
        };
        let (up, v) = steps(Viewport::new(), &mut conv, Scroll::Up(1), 6);
        assert_eq!(
            up,
            [
                at(request, 2),
                at(request, 1),
                at(request, 0),
                at(report, 2),
                at(report, 1),
                at(report, 0),
                at(n4, 0),
            ]
        );
        let (down, v) = steps(v, &mut conv, Scroll::Down(1), 5);
        assert_eq!(
            down,
            [
                at(n4, 0),
                at(report, 0),
                at(report, 1),
                at(report, 2),
                at(request, 0),
                at(request, 1),
            ]
        );
        let (_, v) = steps(v, &mut conv, Scroll::Down(1), 1);
        assert!(v.following());
    }

    #[test]
    fn a_hold_keeps_its_text_row_when_the_entry_before_is_dropped() {
        let mut conv = page(Conversation::new(64 * 3, 64));
        let request = push_request(&mut conv.store, &"r".repeat(64));
        let note = conv.store.push_note("a\nb\nc").unwrap();
        conv.store.push_note("tail").unwrap();
        let held = |conv: &mut Page, down| {
            let mut v = Viewport::new();
            v.fit(40, 2);
            v.scroll(conv, Scroll::Top);
            v.scroll(conv, Scroll::Down(down));
            v
        };
        let mut blank = held(&mut conv, 3);
        let mut second = held(&mut conv, 5);
        assert_eq!(blank.top(&mut conv), Some(Pos { item: note, row: 0 }));
        assert_eq!(second.top(&mut conv), Some(Pos { item: note, row: 2 }));
        for _ in 0..2 {
            conv.store.push_note(&"d".repeat(64)).unwrap();
        }
        assert!(!conv.has_item(request) && conv.has_item(note));
        assert_eq!(conv.lead(note).rows(), 0);
        assert_eq!(blank.top(&mut conv), Some(Pos { item: note, row: 0 }));
        assert_eq!(second.top(&mut conv), Some(Pos { item: note, row: 1 }));
        assert_eq!(region(&mut second, &mut conv)[0], "b");
        assert!(!blank.following() && !second.following());
    }

    #[test]
    fn a_hold_let_go_of_comes_back_until_its_frame_is_shown_and_a_scroll_wins() {
        let mut conv = lines(30);
        let let_go = |conv: &mut Page| {
            let mut v = fitted(40, 8);
            v.scroll(conv, Scroll::Up(2));
            assert_eq!(region(&mut v, conv)[0], "line 20");
            v.fit(40, 10);
            v.top(conv);
            assert!(v.following());
            v
        };
        let mut v = let_go(&mut conv);
        v.not_shown();
        assert!(!v.following());
        v.fit(40, 8);
        assert_eq!(region(&mut v, &mut conv)[0], "line 20");
        let mut v = let_go(&mut conv);
        v.shown();
        v.not_shown();
        assert!(v.following());
        let mut v = let_go(&mut conv);
        v.scroll(&mut conv, Scroll::Down(1));
        v.not_shown();
        assert!(v.following());
        let mut v = let_go(&mut conv);
        v.not_shown();
        v.not_shown();
        v.top(&mut conv);
        assert!(v.following(), "the rest fits the region again");
        v.not_shown();
        v.shown();
        v.not_shown();
        assert!(!v.following(), "taken back once, a hold is the view's own");
    }

    fn held(v: &Viewport) -> Option<(EntryId, At)> {
        v.anchor.map(|hold| (hold.item, hold.at))
    }

    /// The top row's entry and its text, drawn without a prefix.
    fn top_text(v: &mut Viewport, conv: &mut Page) -> (EntryId, String) {
        let pos = v.top(conv).unwrap();
        let At::Text(row) = v.rows().hold(conv, pos).at else {
            panic!("{pos:?} is on a lead row");
        };
        let mut rows = Vec::new();
        conv.rows_of(pos.item, v.width, row..row + 1, &mut rows);
        let mut text = String::new();
        conv.draw(pos.item, &rows[0], &mut |_, c| {
            text.push(c);
            Flow::More
        });
        (pos.item, text)
    }

    fn switch(v: &mut Viewport, conv: &mut Page) {
        let on = !conv.formatted();
        v.keep(conv, |page| page.set_formatted(on));
    }

    /// A formatted page holding a report of `text` between notes.
    fn report_page(text: &str) -> (Page, EntryId) {
        let mut conv = page(Conversation::new(1 << 20, 4096));
        conv.set_formatted(true);
        conv.store.push_note("before").unwrap();
        let id = push_report(&mut conv.store, text);
        for i in 0..10 {
            conv.store.push_note(&format!("after {i}")).unwrap();
        }
        (conv, id)
    }

    fn bold_paragraph() -> String {
        (0..120)
            .map(|i| match i % 5 {
                4 => format!("**w{i}**"),
                _ => format!("w{i}"),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn linked_sources() -> String {
        (0..10)
            .map(|i| format!("- **Source {i}**: see [the report](https://example.com/{i}) here."))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_held_view_keeps_its_text_across_a_switch() {
        let md = format!("First paragraph.\n\n{}", bold_paragraph());
        let (mut conv, report) = report_page(&md);
        let mut v = fitted(40, 3);
        v.scroll(&mut conv, Scroll::Top);
        v.scroll(&mut conv, Scroll::Down(12));
        let (item, formatted) = top_text(&mut v, &mut conv);
        assert_eq!(item, report);
        let first = formatted.split(' ').next().unwrap().to_string();
        assert!(
            first.starts_with('w') && !formatted.contains('*'),
            "{formatted:?}"
        );
        switch(&mut v, &mut conv);
        assert!(!conv.formatted());
        let (item, sent) = top_text(&mut v, &mut conv);
        assert_eq!(item, report);
        let words: Vec<&str> = sent.split(' ').map(|w| w.trim_matches('*')).collect();
        assert!(words.contains(&first.as_str()), "{first} in {sent:?}");
        switch(&mut v, &mut conv);
        assert_eq!(top_text(&mut v, &mut conv), (report, formatted));

        let mut following = fitted(40, 3);
        switch(&mut following, &mut conv);
        assert!(following.following());
        assert_eq!(region(&mut following, &mut conv)[2], "after 9");

        let mut lead = fitted(40, 3);
        lead.scroll(&mut conv, Scroll::Top);
        lead.scroll(&mut conv, Scroll::Down(1));
        assert_eq!(held(&lead), Some((report, At::Lead(1))));
        switch(&mut lead, &mut conv);
        assert_eq!(held(&lead), Some((report, At::Lead(1))));

        let mut unfitted = Viewport::new();
        switch(&mut unfitted, &mut conv);
        assert!(unfitted.following());
        let mut notes = lines(30);
        let mut v = fitted(40, 4);
        v.scroll(&mut notes, Scroll::Up(3));
        let top = held(&v);
        switch(&mut v, &mut notes);
        assert_eq!(held(&v), top);
        assert_eq!(region(&mut v, &mut notes)[0], "line 23");
    }

    #[test]
    fn any_number_of_switches_returns_each_view_to_the_same_row() {
        let mut moved = 0;
        for text in [bold_paragraph(), linked_sources()] {
            for start in [true, false] {
                let (mut conv, id) = report_page(&text);
                conv.set_formatted(start);
                let rows = conv.item_rows(id, 40);
                assert!(rows > 8, "{rows}");
                for row in 0..rows {
                    let place = conv.place(id, 40, row);
                    conv.set_formatted(!start);
                    let there = conv.row_at(id, 40, place);
                    conv.set_formatted(start);
                    moved += usize::from(there != row);
                    let mut v = fitted(40, 4);
                    v.anchor = Some(Hold {
                        item: id,
                        at: At::Text(row),
                    });
                    let mut tops = Vec::new();
                    for _ in 0..20 {
                        switch(&mut v, &mut conv);
                        tops.push(held(&v));
                    }
                    assert_eq!(conv.formatted(), start);
                    for (k, top) in tops.iter().enumerate() {
                        let at = [there, row][k % 2];
                        assert_eq!(*top, Some((id, At::Text(at))), "{start} {row} {k}");
                    }
                }
            }
        }
        assert!(moved > 0, "no row moves in the other view");
    }

    #[test]
    fn a_scroll_between_two_switches_takes_a_fresh_place() {
        let (mut conv, id) = report_page(&bold_paragraph());
        let rows = conv.item_rows(id, 40);
        let mut moved = 0;
        for row in 1..rows - 1 {
            let mut v = fitted(40, 4);
            v.anchor = Some(Hold {
                item: id,
                at: At::Text(row),
            });
            switch(&mut v, &mut conv);
            let there = held(&v);
            v.scroll(&mut conv, Scroll::Down(1));
            v.scroll(&mut conv, Scroll::Up(1));
            assert_eq!(held(&v), there);
            let Some((_, At::Text(at))) = there else {
                panic!("{there:?}");
            };
            let place = conv.place(id, 40, at);
            switch(&mut v, &mut conv);
            let fresh = conv.row_at(id, 40, place);
            assert_eq!(held(&v), Some((id, At::Text(fresh))), "row {row}");
            moved += usize::from(fresh != row);
        }
        assert!(moved > 0, "no row tells a fresh place from the one kept");
    }

    #[test]
    fn a_hold_resized_or_moved_since_a_switch_takes_a_fresh_place() {
        let (mut conv, id) = report_page(&bold_paragraph());
        let rows = conv.item_rows(id, 40);
        let mut moved = 0;
        for row in 0..rows {
            let mut v = fitted(40, 4);
            v.anchor = Some(Hold {
                item: id,
                at: At::Text(row),
            });
            let kept = conv.place(id, 40, row);
            switch(&mut v, &mut conv);
            let Some((_, At::Text(at))) = held(&v) else {
                panic!("{:?}", held(&v));
            };
            v.fit(60, 4);
            let place = conv.place(id, 60, at);
            switch(&mut v, &mut conv);
            let fresh = conv.row_at(id, 60, place);
            assert_eq!(held(&v), Some((id, At::Text(fresh))), "row {row}");
            moved += usize::from(fresh != conv.row_at(id, 60, kept));
        }
        assert!(moved > 0, "no row tells a fresh place from the one kept");

        let mut conv = page(Conversation::new(2048, 2048));
        conv.set_formatted(true);
        let id = push_report(&mut conv.store, &bold_paragraph());
        let note = conv.store.push_note("after").unwrap();
        let mut v = fitted(40, 1);
        let row = conv.item_rows(id, 40) - 2;
        v.anchor = Some(Hold {
            item: id,
            at: At::Text(row),
        });
        switch(&mut v, &mut conv);
        conv.store.seen(id, note);
        conv.store.push_note(&"n".repeat(1500)).unwrap();
        assert!(!conv.has_item(id));
        let first = conv.first_item().unwrap();
        assert_eq!(
            v.top(&mut conv),
            Some(Pos {
                item: first,
                row: 0
            })
        );
        switch(&mut v, &mut conv);
        assert_eq!(held(&v), Some((first, At::Text(0))));
    }

    #[test]
    fn a_change_that_changes_no_row_leaves_the_view_alone() {
        let md = "```\nfirst\n\nsecond\n\nthird\n```\n\n---\n\nlast";
        let (mut conv, id) = report_page(md);
        let rows = conv.item_rows(id, 40);
        let row = (0..rows)
            .find(|&r| {
                let place = conv.place(id, 40, r);
                conv.row_at(id, 40, place) != r
            })
            .expect("a row that shares its place with the one above");
        let mut v = fitted(40, 4);
        v.anchor = Some(Hold {
            item: id,
            at: At::Text(row),
        });
        let view = conv.view();
        v.keep(&mut conv, |page| {
            page.set_marks(crate::screen::markdown::Marks {
                console: false,
                surface: true,
                plain: false,
            });
        });
        assert_eq!(conv.view(), view);
        assert_eq!(held(&v), Some((id, At::Text(row))));
    }

    #[test]
    fn a_switch_drops_a_hold_let_go_of_and_a_change_of_nothing_keeps_it() {
        let let_go = |conv: &mut Page| {
            let mut v = fitted(40, 8);
            v.scroll(conv, Scroll::Up(2));
            v.fit(40, 10);
            v.top(conv);
            assert!(v.following());
            v
        };
        let mut conv = lines(30);
        let mut v = let_go(&mut conv);
        switch(&mut v, &mut conv);
        v.not_shown();
        assert!(v.following());
        let mut v = let_go(&mut conv);
        v.keep(&mut conv, |_| {});
        v.not_shown();
        assert!(!v.following());
    }

    #[test]
    fn a_held_row_in_a_conversation_now_empty_has_no_top() {
        let mut conv = lines(30);
        let mut v = fitted(40, 8);
        v.scroll(&mut conv, Scroll::Up(2));
        v.top(&mut conv);
        assert!(!v.following());
        let mut empty = lines(0);
        assert_eq!(v.top(&mut empty), None);
        assert!(!v.following());
    }

    fn framed(v: &mut Viewport, conv: &mut Page) -> Vec<String> {
        let rows = region(v, conv);
        v.shown();
        rows
    }

    /// Lines that join into a few rows when formatted, held above the last
    /// page as sent.
    fn held_as_sent() -> (Page, Viewport, EntryId) {
        let text: String = (0..60).map(|i| format!("line{i:02} lorem\n")).collect();
        let mut conv = page(Conversation::new(1 << 20, 4096));
        conv.store.push_note("before").unwrap();
        let id = push_report(&mut conv.store, &text);
        let mut v = fitted(200, 20);
        v.scroll(&mut conv, Scroll::PageUp);
        framed(&mut v, &mut conv);
        assert!(!v.following());
        (conv, v, id)
    }

    #[test]
    fn a_hold_let_go_of_because_the_other_view_fits_is_taken_again() {
        let (mut conv, mut v, id) = held_as_sent();
        let (top, hold) = (framed(&mut v, &mut conv)[0].clone(), held(&v));
        assert!(top.contains("line"), "{top:?}");
        for _ in 0..3 {
            switch(&mut v, &mut conv);
            framed(&mut v, &mut conv);
            assert!(v.following());
            switch(&mut v, &mut conv);
            assert_eq!(framed(&mut v, &mut conv)[0], top);
            assert_eq!(held(&v), hold);
        }

        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        v.fit(150, 20);
        framed(&mut v, &mut conv);
        conv.store.push_note("after").unwrap();
        framed(&mut v, &mut conv);
        assert!(v.following());
        switch(&mut v, &mut conv);
        assert_eq!(framed(&mut v, &mut conv)[0], top);

        v.anchor = Some(Hold {
            item: id,
            at: At::Lead(1),
        });
        v.kept = None;
        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        assert!(v.following());
        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        assert_eq!(held(&v), Some((id, At::Lead(1))));
    }

    #[test]
    fn a_hold_let_go_of_is_forgotten_once_off_screen_or_scrolled() {
        let (mut conv, mut v, _) = held_as_sent();
        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        for i in 0..40 {
            conv.store.push_note(&format!("after {i}")).unwrap();
        }
        framed(&mut v, &mut conv);
        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        assert!(v.following());

        let (mut conv, mut v, _) = held_as_sent();
        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        v.scroll(&mut conv, Scroll::Bottom);
        switch(&mut v, &mut conv);
        framed(&mut v, &mut conv);
        assert!(v.following());
    }

    #[test]
    fn a_kept_place_does_not_depend_on_the_frames_between_two_switches() {
        type Between = fn(&mut Viewport, &mut Page);
        let between: [Between; 6] = [
            |v, _| v.shown(),
            |v, conv| {
                v.top(conv);
                v.not_shown();
                framed(v, conv);
            },
            |v, conv| {
                v.fit(200, 0);
                framed(v, conv);
                v.fit(200, 20);
                framed(v, conv);
            },
            |v, conv| {
                v.fit(200, 3);
                framed(v, conv);
                v.fit(200, 20);
                framed(v, conv);
            },
            |v, conv| {
                framed(v, conv);
                v.fit(200, 1);
                framed(v, conv);
                v.fit(200, 20);
                framed(v, conv);
            },
            |v, conv| {
                v.fit(200, 15);
                framed(v, conv);
                v.fit(200, 20);
                v.top(conv);
            },
        ];
        for (k, between) in between.into_iter().enumerate() {
            let (mut conv, mut v, _) = held_as_sent();
            let hold = held(&v);
            v.top(&mut conv);
            switch(&mut v, &mut conv);
            between(&mut v, &mut conv);
            switch(&mut v, &mut conv);
            v.shown();
            framed(&mut v, &mut conv);
            assert_eq!(held(&v), hold, "{k}");
        }
    }

    #[test]
    fn a_view_never_scrolled_follows_over_every_switch() {
        let (mut conv, mut v, _) = held_as_sent();
        v.scroll(&mut conv, Scroll::Bottom);
        for height in [20, 3, 0, 60, 20] {
            v.fit(200, height);
            framed(&mut v, &mut conv);
            switch(&mut v, &mut conv);
            conv.store.push_note("newest").unwrap();
            framed(&mut v, &mut conv);
            assert!(v.following(), "{height}");
        }
    }
}
