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

/// Where the conversation region looks: following the newest row, or held at a
/// row while new output arrives below it.
#[derive(Debug, Default)]
pub struct Viewport {
    anchor: Option<Hold>,
    /// The hold [`Viewport::top`] let go of for a frame not yet known shown.
    released: Option<Hold>,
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
}
