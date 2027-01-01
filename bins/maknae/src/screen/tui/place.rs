use super::measure::{first_unit, widest_char, Fill, Unit};
use ratatui::buffer::Buffer;
use ratatui::layout::Position;
use ratatui::style::{Color, Style};
use unicode_width::UnicodeWidthChar;

/// Ends a row whose text did not all fit.
pub(crate) const CUT: &str = "…";
const CUT_UNIT: Unit<'static> = Unit {
    text: CUT,
    symbol: CUT,
    cols: 1,
    apart: 1,
};

/// What [`place_row`] put in the row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Placed {
    /// The columns used, [`CUT`] included.
    pub cols: u16,
    /// Every unit of the text is in the row.
    pub whole: bool,
}

/// Puts already-escaped `text` in row `y` from column `x`, in at most `width`
/// columns and [`super::CELL_BYTES`] bytes a column. A row that does not fit
/// ends with [`CUT`] and is never `whole`.
pub(crate) fn place_row(
    buf: &mut Buffer,
    x: u16,
    y: u16,
    width: u16,
    text: &str,
    style: Style,
) -> Placed {
    let area = buf.area;
    let cols = if area.contains(Position { x, y }) {
        width.min(area.right() - x)
    } else {
        0
    };
    if cols == 0 {
        return Placed {
            cols: 0,
            whole: text.is_empty(),
        };
    }
    let mut row = Row {
        ground: buf[(x, y)].bg,
        buf,
        x,
        y,
        style,
        cols,
        edge: area.right() - x,
        fill: Fill::default(),
    };
    let mut room = row.fill;
    let mut rest = text;
    while let Some(unit) = first_unit(rest) {
        if row.admits(&CUT_UNIT) {
            room = row.fill;
        }
        if !row.put(&unit) {
            return row.cut(room);
        }
        rest = &rest[unit.text.len()..];
    }
    Placed {
        cols: row.fill.cols(),
        whole: true,
    }
}

/// Whether all of `text` is placed in a buffer exactly `width` columns wide.
#[cfg(test)]
pub(crate) fn placed_whole(text: &str, width: u16) -> bool {
    let mut buf = Buffer::empty(ratatui::layout::Rect::new(0, 0, width, 1));
    place_row(&mut buf, 0, 0, width, text, Style::default()).whole
}

/// Whether terminals may disagree on the columns `symbol` takes. One that
/// draws it past its cells covers text a later frame would not send again.
pub(super) fn unsure(symbol: &str) -> bool {
    let mut chars = symbol.chars();
    match (chars.next(), chars.next()) {
        // glibc and Vim join these two to the character before them.
        (Some('\u{2d7f}' | '\u{1171e}'), None) => true,
        (Some(c), None) => widest_char(c) != c.width().unwrap_or(0),
        (first, _) => first.is_some(),
    }
}

struct Row<'b> {
    buf: &'b mut Buffer,
    /// The background under the row, kept where its text leaves a cell empty.
    ground: Color,
    x: u16,
    y: u16,
    style: Style,
    cols: u16,
    edge: u16,
    fill: Fill,
}

impl Row<'_> {
    fn admits(&self, unit: &Unit<'_>) -> bool {
        let mut fill = self.fill;
        fill.take(unit, self.cols, self.edge)
    }

    fn put(&mut self, unit: &Unit<'_>) -> bool {
        let x = self.x + self.fill.cols();
        if !self.fill.take(unit, self.cols, self.edge) {
            return false;
        }
        self.buf[(x, self.y)]
            .set_symbol(unit.symbol)
            .set_style(self.style);
        for k in 1..unit.cols {
            self.clear(x + k, self.style.bg.unwrap_or(self.ground));
        }
        true
    }

    fn clear(&mut self, x: u16, background: Color) {
        let cell = &mut self.buf[(x, self.y)];
        cell.reset();
        cell.bg = background;
    }

    /// Takes back the units after `room`, the last fill that [`CUT`] fits, then puts it.
    fn cut(mut self, room: Fill) -> Placed {
        for k in room.cols()..self.fill.cols() {
            self.clear(self.x + k, self.ground);
        }
        self.fill = room;
        let marked = self.put(&CUT_UNIT);
        debug_assert!(marked);
        Placed {
            cols: self.fill.cols(),
            whole: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CELL_BYTES, REPLACEMENT};
    use super::*;
    use crate::screen::wrap::rows_for;
    use ratatui::buffer::{Cell, CellWidth};
    use ratatui::layout::Rect;
    use ratatui::style::Modifier;
    use unicode_segmentation::UnicodeSegmentation;

    fn row(cols: u16) -> Buffer {
        Buffer::empty(Rect::new(0, 0, cols, 1))
    }

    /// The row's symbols, a wide one's covered columns skipped.
    fn shown(buf: &Buffer, y: u16) -> String {
        let area = buf.area;
        let mut out = String::new();
        let mut x = area.left();
        while x < area.right() {
            let cell = &buf[(x, y)];
            out.push_str(cell.symbol());
            x += cell.cell_width().max(1);
        }
        out.trim_end().to_string()
    }

    #[test]
    fn ten_hearts_then_text_is_cut_visibly_and_never_reported_whole() {
        let heart = "\u{2764}\u{fe0f}";
        let text = format!("{}HIDDENTAIL", heart.repeat(10));
        let style = Style::new().fg(Color::Red);
        let mut buf = row(40);
        assert_eq!(
            place_row(&mut buf, 0, 0, 20, &text, style),
            Placed {
                cols: 19,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), format!("{}{CUT}", heart.repeat(9)));
        assert_eq!(buf[(18, 0)].fg, Color::Red);
        for x in 0..40 {
            assert!(
                !buf[(x, 0)]
                    .symbol()
                    .contains(|c: char| "HIDENTAL".contains(c)),
                "{x}"
            );
        }
        let mut buf = row(40);
        assert_eq!(
            place_row(&mut buf, 0, 0, 30, &text, style),
            Placed {
                cols: 30,
                whole: true
            }
        );
        assert_eq!(shown(&buf, 0), text);
    }

    #[test]
    fn text_that_fits_is_whole_and_uses_its_columns() {
        let style = Style::new().fg(Color::Green).add_modifier(Modifier::BOLD);
        for (text, cols) in [("hello", 5), ("한국어", 6), ("a가b", 4)] {
            let mut buf = row(12);
            buf[(4, 0)].set_symbol("z");
            assert_eq!(
                place_row(&mut buf, 3, 0, 8, text, style),
                Placed { cols, whole: true },
                "{text}"
            );
            assert_eq!(shown(&buf, 0), format!("   {text}"), "{text}");
            for x in 3..3 + cols {
                let cell = &buf[(x, 0)];
                if cell.symbol() != " " {
                    assert_eq!(
                        (cell.fg, cell.modifier),
                        (Color::Green, Modifier::BOLD),
                        "{text} {x}"
                    );
                } else {
                    assert_eq!(*cell, Cell::EMPTY, "{text} {x}");
                }
            }
            assert_eq!(buf[(3 + cols, 0)], Cell::EMPTY, "{text}");
        }
    }

    #[test]
    fn a_wide_cluster_that_does_not_fit_the_last_column_cuts_the_row() {
        let mut buf = row(10);
        assert_eq!(
            place_row(&mut buf, 0, 0, 3, "가나", Style::default()),
            Placed {
                cols: 3,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), format!("가{CUT}"));
    }

    #[test]
    fn taking_back_a_wide_cluster_keeps_the_one_before_it() {
        let mut buf = row(10);
        let placed = place_row(&mut buf, 0, 0, 4, "ab가나", Style::default());
        assert_eq!(
            placed,
            Placed {
                cols: 3,
                whole: false
            }
        );
        let cells: Vec<&str> = (0..5).map(|x| buf[(x, 0)].symbol()).collect();
        assert_eq!(cells, ["a", "b", CUT, " ", " "]);
    }

    #[test]
    fn a_row_past_its_byte_budget_is_cut_with_the_mark() {
        let unit = format!("a{}", "\u{20d0}".repeat(7));
        assert_eq!(unit.len(), 22);
        let seven = unit.repeat(7);
        let mut buf = row(100);
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &seven, Style::default()),
            Placed {
                cols: 7,
                whole: true
            }
        );
        assert_eq!(shown(&buf, 0), seven);

        let eight = unit.repeat(8);
        assert!(eight.len() > 10 * CELL_BYTES);
        let mut buf = row(100);
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &eight, Style::default()),
            Placed {
                cols: 8,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), format!("{seven}{CUT}"));
    }

    #[test]
    fn the_mark_takes_back_only_the_bytes_it_needs() {
        let mark = first_unit(CUT).unwrap();
        assert_eq!(
            (mark.text, mark.symbol, mark.cols, mark.apart),
            (
                CUT_UNIT.text,
                CUT_UNIT.symbol,
                CUT_UNIT.cols,
                CUT_UNIT.apart
            )
        );
        let six = format!("a{}", "\u{20d0}".repeat(7)).repeat(6);
        let marked = |base: char, marks: usize| format!("{base}{}", "\u{301}".repeat(marks));

        let room = format!("{six}{}{}d", marked('b', 7), marked('c', 4));
        assert_eq!(room.len(), 10 * CELL_BYTES - CUT.len());
        let mut buf = row(100);
        let text = format!("{room}e\u{301}\u{301}");
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &text, Style::default()),
            Placed {
                cols: 10,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), format!("{room}{CUT}"));

        let short = format!("{six}{}{}", marked('b', 7), marked('c', 5));
        assert_eq!(short.len(), 10 * CELL_BYTES - CUT.len() + 1);
        let mut buf = row(100);
        let text = format!("{short}def");
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &text, Style::default()),
            Placed {
                cols: 8,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), format!("{six}{}{CUT}", marked('b', 7)));
        assert!((8..100).all(|x| buf[(x, 0)] == Cell::EMPTY));
    }

    #[test]
    fn text_that_measures_nothing_is_placed_as_the_replacement() {
        for (text, want) in [
            ("\u{363}", REPLACEMENT.to_string()),
            ("\u{1161}", REPLACEMENT.to_string()),
            (" \u{1161}", format!(" {REPLACEMENT}")),
            ("\u{3164}", REPLACEMENT.to_string()),
            ("x\u{3164}", format!("x{REPLACEMENT}")),
        ] {
            let last = text.graphemes(true).next_back().unwrap();
            assert_eq!(last.cell_width(), 0, "{text:?}");
            let mut buf = row(10);
            let cols = u16::try_from(want.chars().count()).unwrap();
            assert_eq!(
                place_row(&mut buf, 0, 0, 10, text, Style::default()),
                Placed { cols, whole: true },
                "{text:?}"
            );
            assert_eq!(shown(&buf, 0), want, "{text:?}");
        }
    }

    #[test]
    fn sixty_five_thousand_repeats_are_placed_as_units_and_none_is_the_replacement() {
        let text = "\u{915}\u{94d}".repeat(65_536);
        assert_eq!(text.graphemes(true).count(), 1);
        assert_eq!(text.as_str().cell_width(), 0);
        let mut buf = row(10);
        let placed = place_row(&mut buf, 0, 0, 10, &text, Style::default());
        assert!(!placed.whole);
        let drawn = shown(&buf, 0);
        assert!(drawn.ends_with(CUT), "{drawn:?}");
        assert!(!drawn.contains(REPLACEMENT), "{drawn:?}");
        assert_eq!(drawn, format!("{}{CUT}", "\u{915}\u{94d}".repeat(4)));
    }

    #[test]
    fn a_cluster_takes_the_columns_of_the_terminal_that_draws_it_widest() {
        for (text, cols) in [
            ("\u{1112}\u{1161}\u{11ab}", 2),
            ("\u{1f44d}", 2),
            ("\u{2764}\u{fe0f}", 2),
            ("1\u{fe0f}\u{20e3}", 2),
            ("\u{1f1f0}\u{1f1f7}", 4),
            ("e\u{301}", 1),
            ("\u{2713}", 1),
            ("\u{995}\u{9bf}", 2),
            ("\u{995}\u{9be}", 2),
            ("\u{b95}\u{bbe}", 2),
            ("\u{ac00}\u{302e}", 4),
            ("\u{1f44d}\u{1f3fd}", 4),
            ("\u{231a}\u{fe0e}", 2),
            ("\u{1780}\u{17d2}\u{1780}", 2),
            ("\u{16d63}\u{16d67}", 2),
            ("\u{270c}", 2),
            ("\u{ffff}", 6),
            ("\u{1148f}\u{114b0}", 2),
            ("\u{0e17}\u{0e35}\u{0e48}", 1),
        ] {
            let mut buf = row(10);
            assert_eq!(
                place_row(&mut buf, 0, 0, 10, text, Style::default()),
                Placed { cols, whole: true },
                "{text:?}"
            );
            assert_eq!(shown(&buf, 0), text);
        }
    }

    #[test]
    fn a_cluster_wider_than_the_row_cuts_it() {
        let mut buf = row(10);
        let placed = place_row(&mut buf, 0, 0, 3, "\u{1f44d}\u{1f3fd}", Style::default());
        assert_eq!(
            placed,
            Placed {
                cols: 1,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), CUT);
    }

    #[test]
    fn a_cluster_whose_marks_could_pass_the_window_is_cut() {
        for (cluster, w, apart) in [
            ("a\u{1acf}", 1, 2),
            ("e\u{301}\u{302}", 1, 3),
            ("\u{1112}\u{1161}\u{11ab}", 2, 4),
        ] {
            for spare in w..=apart {
                let text = format!("{}{cluster}", "x".repeat(usize::from(10 - spare)));
                let mut buf = row(10);
                let placed = place_row(&mut buf, 0, 0, 10, &text, Style::default());
                assert_eq!(placed.whole, spare == apart, "{cluster:?} {spare}");
            }
            let mut buf = row(10);
            assert!(place_row(&mut buf, 0, 0, w, cluster, Style::default()).whole);
        }
        for (x, whole) in [(8, true), (9, false)] {
            let mut buf = row(10);
            let placed = place_row(&mut buf, x, 0, 10, "e\u{301}", Style::default());
            assert_eq!(placed.whole, whole, "{x}");
        }
        let mut buf = row(4);
        assert!(place_row(&mut buf, 0, 0, 4, "ab가", Style::default()).whole);
    }

    #[test]
    fn only_a_lone_character_every_terminal_draws_alike_is_sure() {
        for sure in [
            "",
            " ",
            "a",
            "\u{e9}",
            "\u{ac00}",
            "\u{2713}",
            CUT,
            REPLACEMENT,
        ] {
            assert!(!unsure(sure), "{sure:?}");
        }
        for symbol in [
            "\u{b95}\u{bbe}",
            "e\u{301}",
            "\u{2764}\u{fe0f}",
            "\u{270c}",
            "\u{3248}",
            "\u{2d7f}",
            "\u{1171e}",
        ] {
            assert!(unsure(symbol), "{symbol:?}");
        }
    }

    #[test]
    fn a_refused_character_is_placed_as_the_replacement() {
        for (text, want) in [
            ("a\u{7}b", format!("a{REPLACEMENT}b")),
            ("\u{202e}x", format!("{REPLACEMENT}x")),
            ("a\u{1b}[31m", format!("a{REPLACEMENT}[31m")),
            ("\u{7f}", REPLACEMENT.to_string()),
        ] {
            let mut buf = row(10);
            let cols = u16::try_from(want.chars().count()).unwrap();
            assert_eq!(
                place_row(&mut buf, 0, 0, 10, text, Style::default()),
                Placed { cols, whole: true },
                "{text:?}"
            );
            assert_eq!(shown(&buf, 0), want, "{text:?}");
        }
    }

    #[test]
    fn a_refused_character_replaces_only_its_own_unit() {
        let text = format!("\u{1b}a{}\u{200d}x", "\u{301}".repeat(200));
        let mut buf = row(40);
        assert_eq!(
            place_row(&mut buf, 0, 0, 40, &text, Style::default()),
            Placed {
                cols: 28,
                whole: true
            }
        );
        assert_eq!(
            shown(&buf, 0),
            format!(
                "{REPLACEMENT}a{}{}x",
                "\u{301}".repeat(7),
                REPLACEMENT.repeat(25)
            )
        );
    }

    #[test]
    fn every_row_wrapped_for_a_width_is_placed_whole_at_that_width() {
        let clusters = [
            "\u{1112}\u{1161}\u{11ab}",
            "\u{1f44d}",
            "\u{2764}\u{fe0f}",
            "1\u{fe0f}\u{20e3}",
            "\u{1f1f0}\u{1f1f7}",
            "e\u{301}",
            "\u{2713}",
            "\u{995}\u{9bf}",
            "\u{995}\u{9be}",
            "\u{b95}\u{bbe}",
            "\u{ac00}\u{302e}",
            "\u{1f44d}\u{1f3fd}",
            "\u{231a}\u{fe0e}",
            "\u{1780}\u{17d2}\u{1780}",
            "\u{16d63}\u{16d67}",
            "\u{270c}",
            "\u{ffff}",
            "\u{1148f}\u{114b0}",
            "\u{0e17}\u{0e35}\u{0e48}",
            "",
            " ",
            "a",
            "\u{e9}",
            "\u{ac00}",
            CUT,
            REPLACEMENT,
            "\u{3248}",
            "\u{2d7f}",
            "\u{1171e}",
            "\u{363}",
            "\u{1161}",
            " \u{1161}",
            "\u{3164}",
            "x\u{3164}",
            "\u{ff76}\u{ff9e}\u{ff9e}\u{ff9e}\u{ff9e}\u{ff9e}\u{ff9e}\u{ff9e}\u{ff9e}\u{ff9e}",
        ];
        let mut spans = Vec::new();
        for cluster in clusters {
            for lead in 0..=8 {
                let text = format!("{}{}", "x".repeat(lead), cluster.repeat(200));
                for width in (8..=40).chain([110, 1020]) {
                    rows_for(&text, width, &mut spans);
                    assert_eq!(spans[0].start, 0, "{cluster:?}");
                    assert_eq!(spans[spans.len() - 1].end, text.len(), "{cluster:?}");
                    for pair in spans.windows(2) {
                        let gap = &text[pair[0].end..pair[1].start];
                        let with_gap = &text[pair[0].start..pair[1].start];
                        assert!(
                            gap.is_empty() || gap == " " && !placed_whole(with_gap, width),
                            "{cluster:?} {width} {gap:?}"
                        );
                    }
                    for span in &spans {
                        let row = &text[span.start..span.end];
                        assert!(placed_whole(row, width), "{cluster:?} {width} {row:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_row_outside_the_buffer_or_of_no_width_places_nothing() {
        let area = Rect::new(2, 1, 10, 2);
        for (x, y, width) in [(1, 1, 5), (12, 1, 5), (2, 3, 5), (2, 0, 5), (2, 1, 0)] {
            let mut buf = Buffer::empty(area);
            assert_eq!(
                place_row(&mut buf, x, y, width, "x", Style::default()),
                Placed {
                    cols: 0,
                    whole: false
                },
                "{x},{y},{width}"
            );
            assert_eq!(
                place_row(&mut buf, x, y, width, "", Style::default()),
                Placed {
                    cols: 0,
                    whole: true
                },
                "{x},{y},{width}"
            );
            assert_eq!(buf, Buffer::empty(area));
        }
        let mut buf = Buffer::empty(area);
        assert_eq!(
            place_row(&mut buf, 8, 2, 10, "abcdef", Style::default()),
            Placed {
                cols: 4,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 2), format!("      abc{CUT}"));
    }

    #[test]
    fn a_cell_left_empty_keeps_the_ground_and_a_wide_unit_its_own_background() {
        let ground = Style::new().bg(Color::Blue);
        let pill = Style::new().fg(Color::White).bg(Color::Red);
        let grounds = |text, style| {
            let mut buf = row(6);
            buf.set_style(buf.area, ground);
            place_row(&mut buf, 0, 0, 5, text, style);
            buf.content.iter().map(|cell| cell.bg).collect::<Vec<_>>()
        };
        use Color::{Blue, Red};
        assert_eq!(grounds("길a", pill), [Red, Red, Red, Blue, Blue, Blue]);
        assert_eq!(grounds("길a", Style::new()), [Blue; 6]);
        // The cut takes the second wide unit back and marks its first column.
        assert_eq!(grounds("a길길b", pill), [Red, Red, Red, Red, Blue, Blue]);
    }
}
