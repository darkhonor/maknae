use super::REPLACEMENT;
use crate::screen::frame::CELL_BYTES;
use ratatui::buffer::{Buffer, CellWidth};
use ratatui::layout::Position;
use ratatui::style::Style;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthChar;

/// Ends a row whose text did not all fit.
pub(crate) const CUT: &str = "…";

/// What [`place_row`] put in the row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Placed {
    /// The columns used, [`CUT`] included.
    pub cols: u16,
    /// Every cluster of the text is in the row.
    pub whole: bool,
}

/// Puts already-escaped `text` in row `y` from column `x`, in at most `width`
/// columns and [`CELL_BYTES`] bytes a column. A row that does not fit ends
/// with [`CUT`] and is never `whole`.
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
    let edge = area.right() - x;
    let mut row = Row {
        buf,
        x,
        y,
        style,
        col: 0,
        cols,
        bytes: usize::from(cols) * CELL_BYTES,
    };
    let mut placed = 0;
    for cluster in text.graphemes(true) {
        if !refused(cluster) && cluster.len() > row.bytes {
            return row.cut(&text[..placed]);
        }
        let (symbol, w) = shown(cluster);
        let fits = w <= row.cols - row.col && drawn_apart(symbol) <= usize::from(edge - row.col);
        if !fits || symbol.len() > row.bytes {
            return row.cut(&text[..placed]);
        }
        row.put(symbol, w);
        placed += cluster.len();
    }
    Placed {
        cols: row.col,
        whole: true,
    }
}

fn refused(cluster: &str) -> bool {
    cluster.chars().any(maknae_proto::is_display_unsafe)
}

/// The symbol a cluster is placed as, and its columns.
fn shown(cluster: &str) -> (&str, u16) {
    if refused(cluster) {
        return (REPLACEMENT, 1);
    }
    match cluster.cell_width() {
        0 => (REPLACEMENT, 1),
        w => (cluster, w.max(widest(cluster))),
    }
}

/// The columns `symbol` takes in the terminal that draws it widest.
fn widest(symbol: &str) -> u16 {
    let sum: usize = symbol.chars().map(widest_char).sum();
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// The columns `symbol` takes where each of its marks gets its own. Past the
/// window's last column such a mark lands on the character it belongs to.
fn drawn_apart(symbol: &str) -> usize {
    symbol.chars().map(|c| widest_char(c).max(1)).sum()
}

/// Where glibc 2.39, tmux 3.5a or Vim 9.1 draws a character wider than `unicode-width`
/// measures it, their width.
fn widest_char(c: char) -> usize {
    match u32::from(c) {
        0x2065 | 0xFFFE | 0xFFFF => 6,
        0x23ED..=0x23EF
        | 0x23F1
        | 0x23F2
        | 0x23F8..=0x23FA
        | 0x24C2
        | 0x261D
        | 0x26C8
        | 0x26CF
        | 0x26D1
        | 0x26D3
        | 0x26E9
        | 0x26F0
        | 0x26F1
        | 0x26F7..=0x26F9
        | 0x270C
        | 0x270D
        | 0x2934
        | 0x2935 => 2,
        0x302E | 0x302F | 0x3164 | 0x3248..=0x324F | 0x16FF0 | 0x16FF1 | 0x1F000..=0x1FAFF => 2,
        0x09BE | 0x09D7 | 0x0B3E | 0x0B57 | 0x0BBE | 0x0BD7 | 0x0CC0 | 0x0CC2 | 0x0CC7 | 0x0CC8
        | 0x0CCA | 0x0CCB | 0x0CD5 | 0x0CD6 | 0x0D3E | 0x0D4E | 0x0D57 | 0x0DCF | 0x0DDF
        | 0x1715 | 0x1734 | 0x1B35 | 0x1B3B | 0x1B3D | 0x1B43 | 0x1B44 | 0x1BAA | 0x1BF2
        | 0x1BF3 | 0xA8FA | 0xA953 | 0xA9C0 | 0xFFA0 => 1,
        0x111C0..=0x111C3
        | 0x11235
        | 0x1133E
        | 0x1134D
        | 0x11357
        | 0x114B0
        | 0x114BD
        | 0x115AF
        | 0x116B6
        | 0x11930
        | 0x1193D
        | 0x1193F
        | 0x11941
        | 0x11A84..=0x11A89
        | 0x11D46
        | 0x11F02
        | 0x11F41
        | 0x1D165
        | 0x1D166
        | 0x1D16D..=0x1D172 => 1,
        _ => c.width().unwrap_or(0),
    }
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
    x: u16,
    y: u16,
    style: Style,
    col: u16,
    cols: u16,
    bytes: usize,
}

impl Row<'_> {
    fn put(&mut self, symbol: &str, w: u16) {
        let x = self.x + self.col;
        self.buf[(x, self.y)]
            .set_symbol(symbol)
            .set_style(self.style);
        for k in 1..w {
            self.buf[(x + k, self.y)].reset();
        }
        self.col += w;
        self.bytes -= symbol.len();
    }

    /// Takes back the last clusters of `placed` until [`CUT`] fits, then puts it.
    fn cut(mut self, mut placed: &str) -> Placed {
        while self.col == self.cols || self.bytes < CUT.len() {
            let Some(last) = placed.graphemes(true).next_back() else {
                break;
            };
            let (symbol, w) = shown(last);
            self.col -= w;
            self.bytes += symbol.len();
            self.buf[(self.x + self.col, self.y)].reset();
            placed = &placed[..placed.len() - last.len()];
        }
        self.put(CUT, 1);
        Placed {
            cols: self.col,
            whole: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::buffer::Cell;
    use ratatui::layout::Rect;
    use ratatui::style::{Color, Modifier};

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
        let budget = 10 * CELL_BYTES;
        let marked = |marks: usize| format!("a{}", "\u{301}".repeat(marks));

        let mut buf = row(100);
        let long = marked(400);
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &long, Style::default()),
            Placed {
                cols: 1,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), CUT);

        let fits = marked(78);
        assert_eq!(fits.len(), budget - 3);
        let mut buf = row(100);
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &fits, Style::default()),
            Placed {
                cols: 1,
                whole: true
            }
        );
        assert_eq!(shown(&buf, 0), fits);

        let full = format!("{}b", marked(79));
        assert_eq!(full.len(), budget);
        let mut buf = row(100);
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &full, Style::default()),
            Placed {
                cols: 2,
                whole: true
            }
        );

        let mut buf = row(100);
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &format!("{full}c"), Style::default()),
            Placed {
                cols: 1,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), CUT);
        assert!((1..20).all(|x| buf[(x, 0)] == Cell::EMPTY));
    }

    #[test]
    fn the_mark_takes_back_only_the_bytes_it_needs() {
        let marked = |marks: usize| format!("a{}", "\u{301}".repeat(marks));
        let room = format!("{}bc", marked(77));
        assert_eq!(room.len(), 10 * CELL_BYTES - CUT.len());
        let mut buf = row(100);
        let text = format!("{room}e\u{301}\u{301}");
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &text, Style::default()),
            Placed {
                cols: 4,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), format!("{room}{CUT}"));

        let mut buf = row(100);
        let text = format!("{}\u{7}", marked(79));
        assert_eq!(
            place_row(&mut buf, 0, 0, 10, &text, Style::default()),
            Placed {
                cols: 1,
                whole: false
            }
        );
        assert_eq!(shown(&buf, 0), CUT);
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
    fn a_cluster_whose_width_wraps_to_nothing_cuts_the_row() {
        let text = "\u{915}\u{94d}".repeat(65_536);
        assert_eq!(text.graphemes(true).count(), 1);
        assert_eq!(text.as_str().cell_width(), 0);
        let mut buf = row(10);
        let placed = place_row(&mut buf, 0, 0, 10, &text, Style::default());
        assert!(!placed.whole);
        assert_eq!(shown(&buf, 0), CUT);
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
    fn a_refused_cluster_longer_than_the_budget_is_still_one_replacement() {
        let text = format!("\u{1b}a{}\u{200d}x", "\u{301}".repeat(200));
        assert_eq!(text.graphemes(true).count(), 3);
        assert!(text.graphemes(true).nth(1).unwrap().len() > 4 * CELL_BYTES);
        let mut buf = row(4);
        assert_eq!(
            place_row(&mut buf, 0, 0, 4, &text, Style::default()),
            Placed {
                cols: 3,
                whole: true
            }
        );
        assert_eq!(shown(&buf, 0), format!("{REPLACEMENT}{REPLACEMENT}x"));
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
}
