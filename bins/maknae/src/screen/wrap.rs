use super::tui::measure::{joins, measured, Fill, Unit, UNIT_BYTES};
use unicode_width::UnicodeWidthChar;
use zeroize::Zeroizing;

/// A row of text: the byte range `start..end`, end exclusive; a line break is in neither row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RowSpan {
    pub start: usize,
    pub end: usize,
}

/// The columns `c` counts toward the next tab stop: the length of its visible escape
/// for a character [`maknae_proto::is_display_unsafe`] refuses, else its display width.
pub fn cell_width(c: char) -> usize {
    if maknae_proto::is_display_unsafe(c) {
        crate::screen::escape::display_piece(c, &mut [0; crate::screen::escape::DISPLAY_PIECE_MAX])
            .len()
    } else {
        c.width().unwrap_or(0)
    }
}

/// A row [`Wrapper::feed`] closed, and the tag of the character the next row starts at,
/// when that is not after a line break.
pub struct Closed<T> {
    pub span: RowSpan,
    pub next: Option<T>,
}

/// Streams rows out of text fed one character at a time, so text held in
/// several blocks wraps as one. A row holds whole units; from
/// [`UNIT_COLS`](super::tui::measure::UNIT_COLS) columns up, it is placed whole in a row
/// of `width` columns.
pub struct Wrapper<T> {
    width: u16,
    start: usize,
    /// The units before the open one; `None` once a unit too wide for an empty row is in it.
    row: Option<Fill>,
    /// `row` with the open unit taken; `None` when it does not fit.
    with_open: Option<Fill>,
    open: Zeroizing<[u8; UNIT_BYTES + 4]>,
    open_len: usize,
    open_at: usize,
    open_tag: Option<T>,
}

impl<T: Copy> Wrapper<T> {
    pub fn new(width: u16, start: usize) -> Self {
        Self {
            width,
            start,
            row: Some(Fill::default()),
            with_open: Some(Fill::default()),
            open: Zeroizing::new([0; UNIT_BYTES + 4]),
            open_len: 0,
            open_at: start,
            open_tag: None,
        }
    }

    /// `off` is `c`'s byte offset; returns the row `c` closed, if any.
    pub fn feed(&mut self, tag: T, off: usize, c: char) -> Option<Closed<T>> {
        if c == '\n' {
            let span = RowSpan {
                start: self.start,
                end: off,
            };
            self.start = off + 1;
            self.with_open = Some(Fill::default());
            self.open_len = 0;
            return Some(Closed { span, next: None });
        }
        let len = self.open_len;
        let grown = len + c.encode_utf8(&mut self.open[len..]).len();
        if joins(text(&self.open[..grown]), len) {
            self.open_len = grown;
        } else {
            self.row = self.with_open;
            self.open.copy_within(len..grown, 0);
            self.open_len = grown - len;
            self.open_at = off;
            self.open_tag = Some(tag);
        }
        let open = measured(text(&self.open[..self.open_len]));
        self.with_open = taken(self.row, &open, self.width);
        if self.with_open.is_some() || self.open_at == self.start {
            return None;
        }
        let span = RowSpan {
            start: self.start,
            end: self.open_at,
        };
        self.start = self.open_at;
        self.row = Some(Fill::default());
        self.with_open = taken(self.row, &open, self.width);
        Some(Closed {
            span,
            next: self.open_tag,
        })
    }

    pub fn finish(&self, end: usize) -> RowSpan {
        RowSpan {
            start: self.start,
            end,
        }
    }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

/// `row` with `unit` taken, or `None` when it does not fit.
fn taken(row: Option<Fill>, unit: &Unit<'_>, width: u16) -> Option<Fill> {
    let mut fill = row?;
    fill.take(unit, width, width).then_some(fill)
}

#[cfg(test)]
pub fn rows_for(text: &str, width: u16, out: &mut Vec<RowSpan>) {
    out.clear();
    let mut wrapper = Wrapper::new(width, 0);
    for (off, c) in text.char_indices() {
        out.extend(wrapper.feed((), off, c).map(|closed| closed.span));
    }
    out.push(wrapper.finish(text.len()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(text: &str, width: u16) -> Vec<&str> {
        let mut out = Vec::new();
        rows_for(text, width, &mut out);
        out.iter().map(|r| &text[r.start..r.end]).collect()
    }

    fn width_of(s: &str) -> usize {
        s.chars().map(cell_width).sum()
    }

    #[test]
    fn wide_characters_never_split() {
        assert_eq!(rows("ab한글", 3), ["ab", "한", "글"]);
        assert_eq!(rows("a😀b", 2), ["a", "😀", "b"]);
        assert_eq!(rows("한", 1), ["한"]);
        assert_eq!(rows("한\u{301}", 1), ["한\u{301}"]);
        for w in 1..8 {
            for row in rows("x한글😀y가나다", w) {
                assert!(width_of(row) <= usize::from(w) || row.chars().count() == 1);
            }
        }
    }

    #[test]
    fn korean_text_wraps_by_display_width() {
        let text = "안녕하세요 세계";
        assert_eq!(rows(text, 10), ["안녕하세요", " 세계"]);
        assert_eq!(rows(text, 4), ["안녕", "하세", "요 ", "세계"]);
        assert_eq!(rows(text, 15), [text]);
    }

    #[test]
    fn combining_marks_stay_with_their_base() {
        let text = "ab\u{301}c\u{301}\u{302}d";
        assert_eq!(rows(text, 2), ["a", "b\u{301}", "c\u{301}\u{302}", "d"]);
        assert_eq!(rows(text, 1), ["a", "b\u{301}", "c\u{301}\u{302}", "d"]);
    }

    #[test]
    fn line_breaks_end_rows_and_are_in_none() {
        assert_eq!(rows("ab\ncd\n", 10), ["ab", "cd", ""]);
        assert_eq!(rows("", 10), [""]);
        assert_eq!(rows("\n\n", 10), ["", "", ""]);
        assert_eq!(rows("abc\nd", 2), ["ab", "c", "d"]);
    }

    #[test]
    fn a_zero_width_is_one_column() {
        assert_eq!(rows("abc", 0), ["a", "b", "c"]);
    }

    #[test]
    fn an_unsafe_character_is_as_wide_as_its_escape() {
        assert_eq!(cell_width('\u{1b}'), 8);
        assert_eq!(cell_width('\u{202e}'), 8);
        assert_eq!(cell_width('\u{e0001}'), 9);
        assert_eq!(cell_width('a'), 1);
        assert_eq!(cell_width('한'), 2);
        assert_eq!(cell_width('\u{301}'), 0);
    }

    #[test]
    fn a_row_closed_by_a_mark_starts_the_next_row_at_its_base() {
        assert_eq!(rows("xxxxxxxe\u{301}", 8), ["xxxxxxx", "e\u{301}"]);
        let mut wrapper = Wrapper::new(8, 0);
        for (off, c) in "xxxxxxxe".char_indices() {
            assert!(wrapper.feed(off, off, c).is_none(), "{off}");
        }
        let closed = wrapper.feed(8, 8, '\u{301}').unwrap();
        assert_eq!(closed.span, RowSpan { start: 0, end: 7 });
        assert_eq!(closed.next, Some(7));
        assert_eq!(wrapper.finish(10), RowSpan { start: 7, end: 10 });
    }

    #[test]
    fn a_megabyte_of_marks_wraps_on_the_byte_budget() {
        let marks = "\u{20d0}".repeat(349_440);
        assert_eq!(marks.len(), 1_048_320);
        let mut spans = Vec::new();
        rows_for(&marks, 40, &mut spans);
        assert_eq!(spans.len(), 1_680);
        for (i, span) in spans.iter().enumerate() {
            assert_eq!(
                *span,
                RowSpan {
                    start: i * 624,
                    end: (i + 1) * 624
                },
                "{i}"
            );
        }
    }

    #[test]
    fn a_line_break_starts_an_empty_row() {
        assert_eq!(rows("ab\ncd", 2), ["ab", "cd"]);
        assert_eq!(rows("a\n한", 1), ["a", "한"]);
        let mut wrapper = Wrapper::new(2, 0);
        assert!(wrapper.feed('a', 0, 'a').is_none());
        let closed = wrapper.feed('b', 1, '\n').unwrap();
        assert_eq!(closed.span, RowSpan { start: 0, end: 1 });
        assert_eq!(closed.next, None);
        assert_eq!(wrapper.finish(2), RowSpan { start: 2, end: 2 });
    }

    #[test]
    fn rows_are_reused_not_appended() {
        let mut out = vec![RowSpan { start: 9, end: 9 }];
        rows_for("ab", 5, &mut out);
        assert_eq!(out, [RowSpan { start: 0, end: 2 }]);
    }
}
