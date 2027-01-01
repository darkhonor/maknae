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

/// A row [`Wrapper::feed`] closed, and the tag of the character the next row starts
/// at; `None` when that character is not yet fed.
pub struct Closed<T> {
    pub span: RowSpan,
    pub next: Option<T>,
}

/// The rows one character closed, in order: at most two.
pub struct Closes<T>([Option<Closed<T>>; 2]);

impl<T> Closes<T> {
    fn none() -> Self {
        Closes([None, None])
    }

    fn push(&mut self, closed: Closed<T>) {
        let at = usize::from(self.0[0].is_some());
        self.0[at] = Some(closed);
    }
}

impl<T> IntoIterator for Closes<T> {
    type Item = Closed<T>;
    type IntoIter = std::iter::Flatten<std::array::IntoIter<Option<Closed<T>>, 2>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter().flatten()
    }
}

/// The row's last space: where the row ends when it breaks there, and the start,
/// tag and fill of what follows it.
struct Space<T> {
    end: usize,
    next_at: usize,
    next: Option<T>,
    after: Option<Fill>,
    with_open: Option<Fill>,
}

/// Streams rows out of text fed one character at a time, so text held in
/// several blocks wraps as one. A row holds whole units and breaks after its
/// last space; a space that does not fit is in no row. From
/// [`UNIT_COLS`](super::tui::measure::UNIT_COLS) columns up, a row is placed whole
/// in a row of `width` columns.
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
    space: Option<Space<T>>,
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
            space: None,
        }
    }

    /// `off` is `c`'s byte offset; returns the rows `c` closed.
    pub fn feed(&mut self, tag: T, off: usize, c: char) -> Closes<T> {
        let mut closes = Closes::none();
        if c == '\n' {
            if self.dropping() {
                closes.push(self.close(self.open_at, off, Some(tag)));
            }
            closes.push(self.close(off, off + 1, None));
            self.open_len = 0;
            return closes;
        }
        let len = self.open_len;
        let grown = len + c.encode_utf8(&mut self.open[len..]).len();
        if joins(text(&self.open[..grown]), len) {
            self.open_len = grown;
        } else {
            if self.dropping() {
                closes.push(self.close(self.open_at, off, Some(tag)));
            } else {
                self.row = self.with_open;
                if self.is_space() {
                    self.space = Some(Space {
                        end: off,
                        next_at: off,
                        next: Some(tag),
                        after: Some(Fill::default()),
                        with_open: None,
                    });
                } else if let Some(space) = &mut self.space {
                    space.after = space.with_open;
                }
            }
            self.open.copy_within(len..grown, 0);
            self.open_len = grown - len;
            self.open_at = off;
            self.open_tag = Some(tag);
        }
        let open = measured(text(&self.open[..self.open_len]));
        self.with_open = taken(self.row, &open, self.width);
        if let Some(space) = &mut self.space {
            space.with_open = taken(space.after, &open, self.width);
        }
        if self.with_open.is_some() || self.open_at == self.start || self.is_space() {
            return closes;
        }
        if let Some(space) = self.space.take() {
            closes.push(self.close(space.end, space.next_at, space.next));
            self.row = space.after;
            self.with_open = space.with_open;
            if self.with_open.is_some() || self.open_at == self.start {
                return closes;
            }
        }
        closes.push(self.close(self.open_at, self.open_at, self.open_tag));
        let open = measured(text(&self.open[..self.open_len]));
        self.with_open = taken(self.row, &open, self.width);
        closes
    }

    /// The row the text closes at `end`, after the row a space that did not fit closed.
    pub fn finish(&self, end: usize) -> (Option<RowSpan>, RowSpan) {
        let dropped = self.dropping().then_some(RowSpan {
            start: self.start,
            end: self.open_at,
        });
        let start = if dropped.is_some() {
            self.open_at + 1
        } else {
            self.start
        };
        (dropped, RowSpan { start, end })
    }

    /// Whether the row [`Wrapper::finish`] closes last has room for one more column.
    pub fn room(&self) -> bool {
        self.dropping() || taken(self.with_open, &measured(" "), self.width).is_some()
    }

    /// Ends the row at `end`; the next starts at `next_at`, empty.
    fn close(&mut self, end: usize, next_at: usize, next: Option<T>) -> Closed<T> {
        let span = RowSpan {
            start: self.start,
            end,
        };
        self.start = next_at;
        self.row = Some(Fill::default());
        self.with_open = Some(Fill::default());
        self.space = None;
        Closed { span, next }
    }

    fn is_space(&self) -> bool {
        self.open[..self.open_len] == *b" "
    }

    /// Whether the open unit is a space that does not fit after the row's first unit.
    fn dropping(&self) -> bool {
        self.with_open.is_none() && self.open_at != self.start && self.is_space()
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
        out.extend(
            wrapper
                .feed((), off, c)
                .into_iter()
                .map(|closed| closed.span),
        );
    }
    let (dropped, last) = wrapper.finish(text.len());
    out.extend(dropped);
    out.push(last);
}

/// Text of runs of spaces, marks, wide, refused and plain characters, tabs and line breaks.
#[cfg(test)]
pub(crate) fn random_text(seed: &mut u64, chars: usize) -> String {
    const PIECES: [&str; 18] = [
        "a",
        "b",
        "word",
        " ",
        " ",
        " ",
        "  ",
        "\u{301}",
        " \u{301}",
        "한",
        "😀",
        "\u{1b}",
        "\t",
        "\n",
        "e\u{301}",
        "\u{ff76}\u{ff9e}",
        "xyz",
        "\u{3164}",
    ];
    let mut out = String::new();
    while out.chars().count() < chars {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        let piece = PIECES[(*seed % PIECES.len() as u64) as usize];
        let n = 1 + (*seed >> 32) % 6;
        for _ in 0..n {
            out.push_str(piece);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::tui::measure::first_unit;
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
        assert_eq!(rows(text, 10), ["안녕하세요", "세계"]);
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
            assert!(
                wrapper.feed(off, off, c).into_iter().next().is_none(),
                "{off}"
            );
        }
        let closed = wrapper.feed(8, 8, '\u{301}').into_iter().next().unwrap();
        assert_eq!(closed.span, RowSpan { start: 0, end: 7 });
        assert_eq!(closed.next, Some(7));
        assert_eq!(wrapper.finish(10).1, RowSpan { start: 7, end: 10 });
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
        assert!(wrapper.feed('a', 0, 'a').into_iter().next().is_none());
        let closed = wrapper.feed('b', 1, '\n').into_iter().next().unwrap();
        assert_eq!(closed.span, RowSpan { start: 0, end: 1 });
        assert_eq!(closed.next, None);
        assert_eq!(wrapper.finish(2).1, RowSpan { start: 2, end: 2 });
    }

    /// Each row closed while `text` is fed, with the offset its `next` names.
    fn closes(text: &str, width: u16) -> Vec<(RowSpan, Option<usize>)> {
        let mut wrapper = Wrapper::new(width, 0);
        let mut out = Vec::new();
        for (off, c) in text.char_indices() {
            for closed in wrapper.feed(off, off, c) {
                out.push((closed.span, closed.next));
            }
        }
        out
    }

    /// The rows the rule gives, worked out a whole line at a time: a unit is in a
    /// row when each of its prefixes fits there.
    fn reference(text: &str, width: u16) -> Vec<RowSpan> {
        let fits = |fill: Option<Fill>, unit: &str| {
            let mut out = None;
            for (at, c) in unit.char_indices() {
                out = Some(taken(fill, &measured(&unit[..at + c.len_utf8()]), width)?);
            }
            out
        };
        let mut rows = Vec::new();
        let mut line_at = 0;
        for line in text.split('\n') {
            let mut units = Vec::new();
            let mut at = 0;
            while let Some(unit) = first_unit(&line[at..]) {
                units.push(line_at + at..line_at + at + unit.text.len());
                at += unit.text.len();
            }
            let space = |j: usize| &text[units[j].clone()] == " ";
            let (mut i, mut start) = (0, line_at);
            loop {
                let (mut fill, mut j, mut last_space) = (Some(Fill::default()), i, None);
                while j < units.len() {
                    let next = fits(fill, &text[units[j].clone()]);
                    if next.is_none() && j > i {
                        break;
                    }
                    fill = next;
                    if space(j) {
                        last_space = Some(j);
                    }
                    j += 1;
                }
                let (end, next_start, next_i) = if j == units.len() {
                    rows.push(RowSpan {
                        start,
                        end: line_at + line.len(),
                    });
                    break;
                } else if space(j) {
                    (units[j].start, units[j].end, j + 1)
                } else if let Some(k) = last_space {
                    (units[k].end, units[k].end, k + 1)
                } else {
                    (units[j].start, units[j].start, j)
                };
                rows.push(RowSpan { start, end });
                (start, i) = (next_start, next_i);
            }
            line_at += line.len() + 1;
        }
        rows
    }

    #[test]
    fn rows_break_after_the_last_space_and_a_word_starts_the_next() {
        assert_eq!(rows("hello world", 8), ["hello ", "world"]);
        assert_eq!(rows("a bb ccc dddd", 6), ["a bb ", "ccc ", "dddd"]);
        assert_eq!(rows("ab  cd", 3), ["ab ", "cd"]);
        assert_eq!(rows("ab   cd", 3), ["ab ", " cd"]);
        assert_eq!(rows("abcdefgh ij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(rows("x 한글", 4), ["x ", "한글"]);
        assert_eq!(
            closes("hello world", 8),
            [(RowSpan { start: 0, end: 6 }, Some(6))]
        );
    }

    #[test]
    fn a_word_wider_than_the_row_starts_a_row_and_breaks_at_the_column() {
        assert_eq!(
            rows(&format!("    {}", "a".repeat(12)), 10),
            ["    ", "aaaaaaaaaa", "aa"]
        );
        assert_eq!(rows("x abcdefghijkl", 5), ["x ", "abcde", "fghij", "kl"]);
        let text = format!(" {}한", "a".repeat(9));
        assert_eq!(rows(&text, 10), [" ", &"a".repeat(9), "한"]);
        assert_eq!(
            closes(&text, 10),
            [
                (RowSpan { start: 0, end: 1 }, Some(1)),
                (RowSpan { start: 1, end: 10 }, Some(10))
            ]
        );
    }

    #[test]
    fn a_space_that_does_not_fit_is_in_neither_row() {
        assert_eq!(rows("abcde fgh", 5), ["abcde", "fgh"]);
        assert_eq!(rows("abcde   fg", 5), ["abcde", "  fg"]);
        assert_eq!(rows("abcde ", 5), ["abcde", ""]);
        assert_eq!(rows("abcde \nx", 5), ["abcde", "", "x"]);
        assert_eq!(rows("ab de fg", 5), ["ab de", "fg"]);
        let mut spans = Vec::new();
        rows_for("abcde fgh", 5, &mut spans);
        assert_eq!(
            spans,
            [RowSpan { start: 0, end: 5 }, RowSpan { start: 6, end: 9 }]
        );
        assert_eq!(
            closes("abcde fgh", 5),
            [(RowSpan { start: 0, end: 5 }, Some(6))]
        );
        assert_eq!(
            closes("abcde \n", 5),
            [
                (RowSpan { start: 0, end: 5 }, Some(6)),
                (RowSpan { start: 6, end: 6 }, None)
            ]
        );
        let mut wrapper = Wrapper::new(5, 0);
        for (off, c) in "abcde ".char_indices() {
            assert_eq!(wrapper.feed(off, off, c).into_iter().count(), 0, "{off}");
        }
        assert_eq!(
            wrapper.finish(6),
            (
                Some(RowSpan { start: 0, end: 5 }),
                RowSpan { start: 6, end: 6 }
            )
        );
    }

    #[test]
    fn a_space_with_a_mark_is_not_a_space() {
        assert_eq!(rows("abcde \u{301}fg", 5), ["abcde", " \u{301}fg"]);
        assert_eq!(rows("ab de \u{301}x", 5), ["ab ", "de \u{301}x"]);
    }

    #[test]
    fn a_row_has_room_while_one_more_column_fits() {
        let room = |text: &str, width| {
            let mut wrapper = Wrapper::new(width, 0);
            for (off, c) in text.char_indices() {
                for _ in wrapper.feed((), off, c) {}
            }
            wrapper.room()
        };
        assert!(room("", 5));
        assert!(room("abcd", 5));
        assert!(!room("abcde", 5));
        assert!(!room("abc한", 5));
        assert!(room("abcde ", 5));
        assert!(room("abcde\n", 5));
        assert!(!room("한", 1));
    }

    #[test]
    fn rows_follow_the_rule_and_are_the_same_from_any_row_start() {
        let mut seed = 0x9e37_79b9_7f4a_7c15;
        for case in 0..150 {
            let text = random_text(&mut seed, 40 + case % 200);
            for width in (1..=40).chain([110, 1020]) {
                let mut spans = Vec::new();
                rows_for(&text, width, &mut spans);
                assert_eq!(spans, reference(&text, width), "{width} {text:?}");
                for (i, closed) in closes(&text, width).iter().enumerate() {
                    let next = spans[i + 1].start;
                    if let Some(at) = closed.1 {
                        assert_eq!(at, next, "{width} {text:?} {i}");
                    }
                }
                for pair in spans.windows(2) {
                    let gap = &text[pair[0].end..pair[1].start];
                    assert!(matches!(gap, "" | " " | "\n"), "{width} {text:?} {gap:?}");
                }
                let mut from = Vec::new();
                for (i, span) in spans.iter().enumerate().skip(1) {
                    rows_for(&text[span.start..], width, &mut from);
                    let shifted: Vec<RowSpan> = from
                        .iter()
                        .map(|r| RowSpan {
                            start: r.start + span.start,
                            end: r.end + span.start,
                        })
                        .collect();
                    assert_eq!(shifted, spans[i..], "{width} {text:?} {i}");
                }
            }
        }
    }

    #[test]
    fn a_megabyte_of_one_word_of_spaces_or_of_short_words_wraps_in_linear_time() {
        let word = "a".repeat(1 << 20);
        let mut spans = Vec::new();
        rows_for(&word, 40, &mut spans);
        assert_eq!(spans.len(), (1 << 20) / 40 + 1);
        assert!(spans.iter().all(|r| r.end - r.start <= 40));

        let spaces = " ".repeat(41 * 25_000);
        rows_for(&spaces, 40, &mut spans);
        assert_eq!(spans.len(), 25_001);
        for (i, span) in spans.iter().enumerate().take(25_000) {
            assert_eq!(
                *span,
                RowSpan {
                    start: i * 41,
                    end: i * 41 + 40
                }
            );
        }

        let words = "ab ".repeat(13 * 27_000);
        rows_for(&words, 40, &mut spans);
        assert_eq!(spans.len(), 27_000);
        assert!(spans.iter().all(|r| r.end - r.start == 39));
    }

    #[test]
    fn rows_are_reused_not_appended() {
        let mut out = vec![RowSpan { start: 9, end: 9 }];
        rows_for("ab", 5, &mut out);
        assert_eq!(out, [RowSpan { start: 0, end: 2 }]);
    }
}
