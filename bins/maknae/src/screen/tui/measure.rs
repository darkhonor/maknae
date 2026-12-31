use super::{CELL_BYTES, REPLACEMENT};
use ratatui::buffer::CellWidth;
use unicode_segmentation::GraphemeCursor;
use unicode_width::UnicodeWidthChar;

/// The most columns a unit takes drawn apart.
pub(crate) const UNIT_COLS: u16 = 8;
/// The most bytes a unit's text takes: [`UNIT_COLS`] characters of four bytes.
pub(crate) const UNIT_BYTES: usize = 32;

/// The start of a grapheme cluster, at most [`UNIT_COLS`] columns drawn apart:
/// the piece of text that is placed, wrapped and taken back whole.
pub(crate) struct Unit<'t> {
    pub text: &'t str,
    /// What is drawn for `text`: itself, or [`REPLACEMENT`].
    pub symbol: &'t str,
    /// The columns `symbol` takes in the terminal that draws it widest.
    pub cols: u16,
    /// The columns `symbol` takes where each of its marks gets its own.
    pub apart: u16,
}

/// The first unit of `text`; `None` for `""`.
pub(crate) fn first_unit(text: &str) -> Option<Unit<'_>> {
    if let Some(unit) = ascii_unit(text) {
        return Some(unit);
    }
    let text = &text[..unit_len(text)];
    if text.is_empty() {
        return None;
    }
    Some(measured(text))
}

/// Measures `text`, which is one unit.
pub(crate) fn measured(text: &str) -> Unit<'_> {
    let (symbol, cols) = shown(text);
    Unit {
        text,
        symbol,
        cols,
        apart: drawn_apart(symbol),
    }
}

/// Whether the last character of `text`, at `at`, joins the unit `text[..at]`.
pub(crate) fn joins(text: &str, at: usize) -> bool {
    if let [.., b' '..=b'~', b' '..=b'~'] = text.as_bytes() {
        return false;
    }
    drawn_apart(text) <= UNIT_COLS
        && GraphemeCursor::new(at, text.len(), true).is_boundary(text, 0) == Ok(false)
        && text.cell_width() <= UNIT_COLS
}

fn ascii_unit(text: &str) -> Option<Unit<'_>> {
    match text.as_bytes() {
        [b' '..=b'~'] | [b' '..=b'~', b' '..=b'~', ..] => Some(Unit {
            text: &text[..1],
            symbol: &text[..1],
            cols: 1,
            apart: 1,
        }),
        _ => None,
    }
}

fn unit_len(text: &str) -> usize {
    let mut chars = text.char_indices();
    let Some((_, first)) = chars.next() else {
        return 0;
    };
    let mut end = first.len_utf8();
    for (at, c) in chars {
        let next = at + c.len_utf8();
        if !joins(&text[..next], at) {
            break;
        }
        end = next;
    }
    debug_assert!(end <= UNIT_BYTES);
    end
}

/// The symbol `text` is placed as, and its columns.
fn shown(text: &str) -> (&str, u16) {
    if text.chars().any(maknae_proto::is_display_unsafe) {
        return (REPLACEMENT, 1);
    }
    match text.cell_width() {
        0 => (REPLACEMENT, 1),
        w => (text, w.max(widest(text))),
    }
}

/// The columns `symbol` takes in the terminal that draws it widest.
fn widest(symbol: &str) -> u16 {
    let sum: usize = symbol.chars().map(widest_char).sum();
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// The columns `symbol` takes where each of its marks gets its own. Past the
/// window's last column such a mark lands on the character it belongs to.
fn drawn_apart(symbol: &str) -> u16 {
    let sum: usize = symbol.chars().map(|c| widest_char(c).max(1)).sum();
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Where glibc 2.39, tmux 3.5a or Vim 9.1 draws a character wider than `unicode-width`
/// measures it, their width.
pub(super) fn widest_char(c: char) -> usize {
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

/// The columns and bytes of a row taken so far.
#[derive(Clone, Copy, Default)]
pub(crate) struct Fill {
    cols: u16,
    bytes: usize,
}

impl Fill {
    /// Takes `unit` into a row of `width` columns whose buffer ends `edge`
    /// columns from the row's start, if it fits; `false` leaves the fill as it was.
    pub(crate) fn take(&mut self, unit: &Unit<'_>, width: u16, edge: u16) -> bool {
        let bytes = self.bytes + unit.text.len().max(unit.symbol.len());
        let fits = unit.cols <= width.saturating_sub(self.cols)
            && unit.apart <= edge.saturating_sub(self.cols)
            && bytes <= usize::from(width) * CELL_BYTES;
        if fits {
            self.cols += unit.cols;
            self.bytes = bytes;
        }
        fits
    }

    pub(crate) fn cols(&self) -> u16 {
        self.cols
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_segmentation::UnicodeSegmentation;

    const ACUTE: &str = "\u{301}";
    const L: &str = "\u{1100}";
    const VOICED: &str = "\u{ff9e}";

    fn units(text: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(unit) = first_unit(&text[at..]) {
            out.push((at, unit.text.len()));
            at += unit.text.len();
        }
        assert_eq!(at, text.len());
        out
    }

    fn same(a: &Unit<'_>, b: &Unit<'_>) -> bool {
        std::ptr::eq(a.text, b.text)
            && a.symbol == b.symbol
            && (a.cols, a.apart) == (b.cols, b.apart)
    }

    fn texts() -> Vec<String> {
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
        ];
        let mut texts: Vec<String> = clusters.iter().map(|c| (*c).to_string()).collect();
        texts.push(clusters.concat());
        texts.push(format!("a{}", ACUTE.repeat(5000)));
        texts.push("\u{1f1e6}".repeat(7));
        texts.push("\u{915}\u{94d}".repeat(65_536));
        texts.push(L.repeat(50));
        texts.push(format!("\u{ff76}{}", VOICED.repeat(9)));
        texts
    }

    #[test]
    fn a_unit_ends_before_the_ninth_column_drawn_apart() {
        let seven = format!("a{}", ACUTE.repeat(7));
        let unit = first_unit(&seven).unwrap();
        assert_eq!(unit.text, seven);
        assert_eq!((unit.symbol, unit.cols, unit.apart), (seven.as_str(), 1, 8));

        let eight = format!("{seven}{ACUTE}");
        assert_eq!(first_unit(&eight).unwrap().text, seven);
        let rest = first_unit(&eight[seven.len()..]).unwrap();
        assert_eq!(
            (rest.text, rest.symbol, rest.cols, rest.apart),
            (ACUTE, REPLACEMENT, 1, 1)
        );

        let five = L.repeat(5);
        let unit = first_unit(&five).unwrap();
        assert_eq!(unit.text, L.repeat(4));
        assert_eq!((unit.cols, unit.apart), (8, 8));
        assert!(units(&five).iter().all(|&(_, len)| len <= UNIT_BYTES));

        let voiced = format!("\u{ff76}{}", VOICED.repeat(9));
        let unit = first_unit(&voiced).unwrap();
        assert_eq!(unit.text, format!("\u{ff76}{}", VOICED.repeat(3)));
        assert_eq!((unit.cols, unit.apart), (7, 4));
    }

    #[test]
    fn a_prefix_of_a_unit_is_a_unit() {
        let mut texts = texts();
        texts.push(format!("\u{1d400}{}", "\u{1d167}".repeat(7)));
        texts.push(format!("a{}", "\u{20d0}".repeat(9)));
        for text in &texts {
            let unit = first_unit(text).unwrap().text;
            for (at, _) in unit.char_indices().skip(1) {
                let prefix = &unit[..at];
                assert_eq!(first_unit(prefix).unwrap().text, prefix, "{prefix:?}");
            }
        }
    }

    #[test]
    fn units_from_any_unit_start_are_the_same_units() {
        for text in texts() {
            let walked = units(&text);
            let mut clusters = text.grapheme_indices(true).peekable();
            let mut cluster_end = 0;
            for &(at, len) in &walked {
                if at == cluster_end {
                    let (start, cluster) = clusters.next().unwrap();
                    assert_eq!(start, at, "a unit crosses a cluster in {:?}", &text[at..]);
                    cluster_end = start + cluster.len();
                }
                assert!(at + len <= cluster_end, "{:?}", &text[at..at + len]);
                let alone = first_unit(&text[at..cluster_end]).unwrap();
                let resumed = first_unit(&text[at..]).unwrap();
                assert_eq!(resumed.text.len(), len);
                assert!(same(&first_unit(&text[at..at + len]).unwrap(), &resumed));
                assert_eq!(
                    (alone.text, alone.symbol, alone.cols, alone.apart),
                    (resumed.text, resumed.symbol, resumed.cols, resumed.apart)
                );
            }
            assert!(clusters.next().is_none());
            for &(at, len) in walked.iter().rev() {
                assert_eq!(first_unit(&text[at..]).unwrap().text.len(), len);
            }
        }
    }

    #[test]
    fn a_refused_or_empty_measure_is_the_replacement_in_one_column() {
        assert!(first_unit("").is_none());
        for text in [
            "\u{7}",
            "\u{1b}",
            "\u{7f}",
            "\u{202e}",
            "\u{200d}",
            "\r\n",
            ACUTE,
            "\u{301}\u{302}\u{303}",
            "\u{1161}",
            "\u{3164}",
            "\u{363}",
        ] {
            let unit = first_unit(text).unwrap();
            assert_eq!(
                (unit.text, unit.symbol, unit.cols, unit.apart),
                (text, REPLACEMENT, 1, 1),
                "{text:?}"
            );
        }
        let refused_mark = format!("e{ACUTE}\u{200d}");
        assert_eq!(refused_mark.graphemes(true).count(), 1);
        let unit = first_unit(&refused_mark).unwrap();
        assert_eq!(
            (unit.text, unit.symbol, unit.cols, unit.apart),
            (refused_mark.as_str(), REPLACEMENT, 1, 1)
        );
    }

    #[test]
    fn a_unit_takes_the_widest_columns_and_its_marks_apart() {
        for (text, cols, apart) in [
            ("\u{1f1f0}\u{1f1f7}", 4, 4),
            ("\u{2764}\u{fe0f}", 2, 2),
            ("\u{1112}\u{1161}\u{11ab}", 2, 4),
            ("\u{ffff}", 6, 6),
            ("\u{0e17}\u{0e35}\u{0e48}", 1, 3),
            (
                "\u{915}\u{94d}\u{915}\u{94d}\u{915}\u{94d}\u{915}\u{94d}",
                4,
                8,
            ),
        ] {
            let unit = first_unit(text).unwrap();
            assert_eq!(
                (unit.text, unit.symbol, unit.cols, unit.apart),
                (text, text, cols, apart),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_row_takes_a_unit_only_inside_its_columns_its_bytes_and_its_edge() {
        fn unit(text: &str) -> Unit<'_> {
            first_unit(text).unwrap()
        }
        let filled = |text: &str, width, edge| {
            let mut fill = Fill::default();
            let mut rest = text;
            while let Some(u) = first_unit(rest) {
                assert!(fill.take(&u, width, edge), "{rest:?}");
                rest = &rest[u.text.len()..];
            }
            fill
        };
        let taken = |mut fill: Fill, u: &Unit<'_>, width, edge| {
            let before = fill.cols();
            let took = fill.take(u, width, edge);
            assert_eq!(fill.cols(), if took { before + u.cols } else { before });
            took
        };

        assert!(taken(filled("ab", 4, 10), &unit("가"), 4, 10));
        assert!(!taken(filled("abc", 4, 10), &unit("가"), 4, 10));

        let wide_marks = unit("e\u{301}");
        assert_eq!((wide_marks.cols, wide_marks.apart), (1, 2));
        assert!(taken(filled("abc", 10, 5), &wide_marks, 10, 5));
        assert!(!taken(filled("abcd", 10, 5), &wide_marks, 10, 5));

        let sixteen = format!("a{}\u{20d0}", ACUTE.repeat(6));
        let seventeen = format!("a{}{}", ACUTE.repeat(5), "\u{20d0}".repeat(2));
        assert_eq!(
            (sixteen.len(), seventeen.len()),
            (CELL_BYTES, CELL_BYTES + 1)
        );
        assert!(taken(Fill::default(), &unit(&sixteen), 1, 8));
        assert!(!taken(Fill::default(), &unit(&seventeen), 1, 8));

        let refused_long = "\u{20d0}".repeat(6);
        assert_eq!(unit(&refused_long).symbol, REPLACEMENT);
        assert!(!taken(Fill::default(), &unit(&refused_long), 1, 1));
        let refused_short = "\u{20d0}".repeat(5);
        assert!(taken(Fill::default(), &unit(&refused_short), 1, 1));

        let thirty = format!("\u{1d400}{}{ACUTE}", "\u{1d167}".repeat(6));
        let twenty_nine = format!("a{}", "\u{1d167}".repeat(7));
        assert_eq!((thirty.len(), twenty_nine.len()), (30, 29));
        assert!(taken(filled(&twenty_nine, 2, 10), &unit("\u{7}"), 2, 10));
        assert!(!taken(filled(&thirty, 2, 10), &unit("\u{7}"), 2, 10));
    }

    #[test]
    fn printable_ascii_pairs_are_units_of_one_column() {
        let printable = |b: u8| (0x20..=0x7e).contains(&b);
        for first in 0x1f..=0x7f_u8 {
            for second in [None].into_iter().chain((0x1f..=0x7f_u8).map(Some)) {
                let mut text = String::from(char::from(first));
                text.extend(second.map(char::from));
                let short = ascii_unit(&text);
                assert_eq!(
                    short.is_some(),
                    printable(first) && second.is_none_or(printable),
                    "{text:?}"
                );
                if let Some(short) = short {
                    let len = unit_len(&text);
                    assert_eq!(
                        (short.text, short.symbol, short.cols, short.apart, len),
                        (&text[..1], &text[..1], 1, 1, 1),
                        "{text:?}"
                    );
                }
            }
        }
        for text in ["a\u{301}", "a\u{20d0}b", "a가"] {
            assert!(ascii_unit(text).is_none(), "{text:?}");
        }
    }
}
