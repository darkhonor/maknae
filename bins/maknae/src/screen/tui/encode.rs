use super::place::overdrawn;
use super::REPLACEMENT;
use crate::screen::frame::{TerminalSize, CELL_BYTES, MAX_COLS, MAX_ROWS};
use ratatui::backend::{Backend, ClearType, WindowSize};
use ratatui::buffer::{Cell, CellWidth};
use ratatui::layout::{Position, Size};
use ratatui::style::{Color, Modifier};
use std::ops::Range;
use zeroize::{Zeroize, Zeroizing};

/// The longest cursor move: `ESC [ 512 ; 1024 H`.
pub(crate) const MOVE_BYTES: usize = 11;
/// The longest style: every modifier and two RGB colours.
pub(crate) const STYLE_BYTES: usize = 56;
/// Synchronized output on and off, a clear, a style reset and the cursor.
pub(crate) const FRAME_BYTES: usize = 41;

const BEGIN: &[u8] = b"\x1b[?2026h";
const END: &[u8] = b"\x1b[?2026l";

const MODIFIERS: [(Modifier, &[u8]); 9] = [
    (Modifier::BOLD, b";1"),
    (Modifier::DIM, b";2"),
    (Modifier::ITALIC, b";3"),
    (Modifier::UNDERLINED, b";4"),
    (Modifier::SLOW_BLINK, b";5"),
    (Modifier::RAPID_BLINK, b";6"),
    (Modifier::REVERSED, b";7"),
    (Modifier::HIDDEN, b";8"),
    (Modifier::CROSSED_OUT, b";9"),
];

/// The capacity of the frame buffer for a window of `size`.
pub(crate) fn frame_capacity(size: TerminalSize) -> usize {
    let size = clamp(size);
    FRAME_BYTES
        + usize::from(size.rows) * usize::from(size.cols) * (MOVE_BYTES + STYLE_BYTES + CELL_BYTES)
}

fn clamp(size: TerminalSize) -> TerminalSize {
    TerminalSize {
        rows: size.rows.min(MAX_ROWS),
        cols: size.cols.min(MAX_COLS),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum EncodeError {
    /// The frame did not fit its buffer; the buffer was wiped, not grown.
    Overflow,
    /// The buffer is with the writer, or holds a finished frame not yet taken.
    Busy,
    /// A cell lies outside the window.
    Outside,
    /// A clear other than the whole screen.
    Unsupported,
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EncodeError::Overflow => "the frame does not fit its buffer",
            EncodeError::Busy => "the frame buffer is in use",
            EncodeError::Outside => "a cell lies outside the window",
            EncodeError::Unsupported => "only the whole screen can be cleared",
        })
    }
}

impl std::error::Error for EncodeError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Open,
    Done,
}

/// A Ratatui backend that encodes each frame into one buffer it never grows,
/// and answers every query from its own state.
pub(crate) struct Encoder {
    frame: Option<Zeroizing<Vec<u8>>>,
    size: TerminalSize,
    want: usize,
    state: State,
    style: Option<(Color, Color, Modifier)>,
    at: Option<(u16, u16)>,
    covered: (u16, Range<u16>),
    cursor: Position,
    shown: bool,
}

impl Encoder {
    pub(crate) fn new(size: TerminalSize) -> Encoder {
        let want = frame_capacity(size);
        Encoder::with_capacity(size, Zeroizing::new(Vec::with_capacity(want)), want)
    }

    fn with_capacity(size: TerminalSize, frame: Zeroizing<Vec<u8>>, want: usize) -> Encoder {
        Encoder {
            frame: Some(frame),
            size: clamp(size),
            want,
            state: State::Idle,
            style: None,
            at: None,
            covered: (0, 0..0),
            cursor: Position::ORIGIN,
            shown: false,
        }
    }

    pub(crate) fn resize(&mut self, size: TerminalSize) {
        self.size = clamp(size);
        self.want = frame_capacity(size);
    }

    /// The frame `flush` finished, for the writer.
    pub(crate) fn take(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        if self.state != State::Done {
            return None;
        }
        self.state = State::Idle;
        self.frame.take()
    }

    /// The buffer the writer returned; wiped, and replaced if it is too small.
    pub(crate) fn put_back(&mut self, mut frame: Zeroizing<Vec<u8>>) {
        frame.zeroize();
        self.frame = Some(frame);
        self.fit();
    }

    /// Wipes a frame in progress or not yet taken.
    pub(crate) fn abandon(&mut self) {
        if let Some(frame) = self.frame.as_mut() {
            frame.zeroize();
        }
        self.state = State::Idle;
    }

    pub(crate) fn busy(&self) -> bool {
        self.frame.is_none()
    }

    #[cfg(test)]
    fn with_frame(size: TerminalSize, frame: Zeroizing<Vec<u8>>) -> Encoder {
        let want = frame.capacity();
        Encoder::with_capacity(size, frame, want)
    }

    fn fit(&mut self) {
        if let Some(frame) = self.frame.as_mut() {
            if frame.capacity() < self.want {
                *frame = Zeroizing::new(Vec::with_capacity(self.want));
            }
        }
    }

    fn open(&mut self) -> Result<(), EncodeError> {
        match self.state {
            State::Open => return Ok(()),
            State::Done => return Err(EncodeError::Busy),
            State::Idle => {}
        }
        if self.frame.is_none() {
            return Err(EncodeError::Busy);
        }
        self.fit();
        self.state = State::Open;
        self.forget();
        let begun = self.put(BEGIN);
        self.closed(begun)
    }

    fn forget(&mut self) {
        self.style = None;
        self.at = None;
        self.covered = (0, 0..0);
    }

    /// Any error leaves no part of the frame behind.
    fn closed<T>(&mut self, result: Result<T, EncodeError>) -> Result<T, EncodeError> {
        if result.is_err() {
            self.abandon();
        }
        result
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let frame = self.frame.as_mut().ok_or(EncodeError::Busy)?;
        if frame.capacity() - frame.len() < bytes.len() {
            return Err(EncodeError::Overflow);
        }
        frame.extend_from_slice(bytes);
        Ok(())
    }

    fn num(&mut self, n: u16) -> Result<(), EncodeError> {
        let mut digits = [0u8; 5];
        let mut at = digits.len();
        let mut n = n;
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.put(&digits[at..])
    }

    fn move_to(&mut self, x: u16, y: u16) -> Result<(), EncodeError> {
        self.put(b"\x1b[")?;
        self.num(y + 1)?;
        self.put(b";")?;
        self.num(x + 1)?;
        self.put(b"H")
    }

    fn sgr(&mut self, fg: Color, bg: Color, modifier: Modifier) -> Result<(), EncodeError> {
        self.put(b"\x1b[0")?;
        for (m, code) in MODIFIERS {
            if modifier.contains(m) {
                self.put(code)?;
            }
        }
        self.colour(fg, 30)?;
        self.colour(bg, 40)?;
        self.put(b"m")
    }

    fn colour(&mut self, colour: Color, base: u16) -> Result<(), EncodeError> {
        let basic = match colour {
            Color::Reset => return Ok(()),
            Color::Black => base,
            Color::Red => base + 1,
            Color::Green => base + 2,
            Color::Yellow => base + 3,
            Color::Blue => base + 4,
            Color::Magenta => base + 5,
            Color::Cyan => base + 6,
            Color::Gray => base + 7,
            Color::DarkGray => base + 60,
            Color::LightRed => base + 61,
            Color::LightGreen => base + 62,
            Color::LightYellow => base + 63,
            Color::LightBlue => base + 64,
            Color::LightMagenta => base + 65,
            Color::LightCyan => base + 66,
            Color::White => base + 67,
            Color::Indexed(n) => {
                self.put(b";")?;
                self.num(base + 8)?;
                self.put(b";5;")?;
                return self.num(n.into());
            }
            Color::Rgb(r, g, b) => {
                self.put(b";")?;
                self.num(base + 8)?;
                self.put(b";2;")?;
                self.num(r.into())?;
                self.put(b";")?;
                self.num(g.into())?;
                self.put(b";")?;
                return self.num(b.into());
            }
        };
        self.put(b";")?;
        self.num(basic)
    }

    fn cell(&mut self, x: u16, y: u16, cell: &Cell) -> Result<(), EncodeError> {
        if x >= self.size.cols || y >= self.size.rows {
            return Err(EncodeError::Outside);
        }
        if self.covered.0 == y && self.covered.1.contains(&x) {
            return Ok(());
        }
        let symbol = cell.symbol();
        let refused = symbol.chars().any(maknae_proto::is_display_unsafe);
        let width = if refused && symbol.len() == 1 {
            1
        } else {
            cell.cell_width()
        };
        let replaced = refused || width == 0 || overdrawn(symbol, width);
        let width = width.max(1);
        let end = x.checked_add(width).filter(|end| *end <= self.size.cols);
        let end = end.ok_or(EncodeError::Outside)?;
        if self.at != Some((x, y)) {
            self.move_to(x, y)?;
        }
        let style = (cell.fg, cell.bg, cell.modifier);
        if self.style != Some(style) {
            self.sgr(style.0, style.1, style.2)?;
            self.style = Some(style);
        }
        if replaced {
            for _ in 0..width {
                self.put(REPLACEMENT.as_bytes())?;
            }
        } else {
            if width > 1 {
                for _ in 0..width {
                    self.put(b" ")?;
                }
                self.move_to(x, y)?;
            }
            self.put(symbol.as_bytes())?;
        }
        let ascii = matches!(symbol.as_bytes(), [0x20..=0x7e]);
        self.at = (ascii && width == 1).then_some((end, y));
        self.covered = (y, x + 1..end);
        Ok(())
    }

    fn cells<'a>(
        &mut self,
        content: impl Iterator<Item = (u16, u16, &'a Cell)>,
    ) -> Result<(), EncodeError> {
        for (x, y, cell) in content {
            self.cell(x, y, cell)?;
        }
        Ok(())
    }

    fn wipe_to_begin(&mut self) -> Result<(), EncodeError> {
        let frame = self.frame.as_mut().ok_or(EncodeError::Busy)?;
        frame[BEGIN.len()..].zeroize();
        frame.truncate(BEGIN.len());
        self.forget();
        self.put(b"\x1b[2J")
    }

    fn trailer(&mut self) -> Result<(), EncodeError> {
        self.put(b"\x1b[0m")?;
        let Position { x, y } = self.cursor;
        if self.shown && x < self.size.cols && y < self.size.rows {
            self.move_to(x, y)?;
            self.put(b"\x1b[?25h")?;
        } else {
            self.put(b"\x1b[?25l")?;
        }
        self.put(END)?;
        self.state = State::Done;
        Ok(())
    }
}

impl Backend for Encoder {
    type Error = EncodeError;

    fn draw<'a, I>(&mut self, content: I) -> Result<(), EncodeError>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        self.open()?;
        let drawn = self.cells(content);
        self.closed(drawn)
    }

    fn hide_cursor(&mut self) -> Result<(), EncodeError> {
        self.shown = false;
        Ok(())
    }

    fn show_cursor(&mut self) -> Result<(), EncodeError> {
        self.shown = true;
        Ok(())
    }

    fn get_cursor_position(&mut self) -> Result<Position, EncodeError> {
        Ok(self.cursor)
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> Result<(), EncodeError> {
        self.cursor = position.into();
        Ok(())
    }

    fn clear(&mut self) -> Result<(), EncodeError> {
        self.open()?;
        let cleared = self.wipe_to_begin();
        self.closed(cleared)
    }

    fn clear_region(&mut self, clear_type: ClearType) -> Result<(), EncodeError> {
        match clear_type {
            ClearType::All => self.clear(),
            ClearType::AfterCursor
            | ClearType::BeforeCursor
            | ClearType::CurrentLine
            | ClearType::UntilNewLine => Err(EncodeError::Unsupported),
        }
    }

    fn size(&self) -> Result<Size, EncodeError> {
        Ok(Size::new(self.size.cols, self.size.rows))
    }

    fn window_size(&mut self) -> Result<WindowSize, EncodeError> {
        Ok(WindowSize {
            columns_rows: self.size()?,
            pixels: Size::new(0, 0),
        })
    }

    fn flush(&mut self) -> Result<(), EncodeError> {
        self.open()?;
        let finished = self.trailer();
        self.closed(finished)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::testing::{Term, FRAME_END};
    use crate::screen::tui::place::place_row;
    use crate::screen::tui::REPLACEMENT;
    use ratatui::buffer::CellWidth;
    use ratatui::style::{Color, Modifier, Style};
    use ratatui::Terminal;

    fn size(rows: u16, cols: u16) -> TerminalSize {
        TerminalSize { rows, cols }
    }

    fn cell(symbol: &str, style: Style) -> Cell {
        let mut c = Cell::EMPTY;
        c.set_symbol(symbol).set_style(style);
        c
    }

    fn plain(symbol: &str) -> Cell {
        cell(symbol, Style::default())
    }

    /// One frame of `cells`, the cursor hidden.
    fn frame(enc: &mut Encoder, cells: &[(u16, u16, &Cell)]) -> Zeroizing<Vec<u8>> {
        enc.draw(cells.iter().copied()).unwrap();
        enc.hide_cursor().unwrap();
        enc.flush().unwrap();
        enc.take().expect("a finished frame")
    }

    fn replay(bytes: &[u8], rows: usize, cols: usize) -> Term {
        let mut t = Term::new(rows, cols);
        t.feed(bytes);
        t
    }

    fn moves(bytes: &[u8]) -> Vec<&[u8]> {
        sequences(bytes)
            .into_iter()
            .filter(|s| s.ends_with(b"H"))
            .collect()
    }

    fn sequences(bytes: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(start) = bytes[at..].iter().position(|b| *b == 0x1b) {
            let start = at + start;
            let len = bytes[start + 2..]
                .iter()
                .position(|b| (0x40..=0x7e).contains(b))
                .unwrap()
                + 3;
            out.push(&bytes[start..start + len]);
            at = start + len;
        }
        out
    }

    #[test]
    fn a_frame_replays_to_the_cells_drawn_inside_synchronized_output() {
        let mut enc = Encoder::new(size(5, 10));
        let (h, i, ga) = (plain("h"), plain("i"), plain("가"));
        enc.draw([(0, 0, &h), (1, 0, &i), (3, 2, &ga)].into_iter())
            .unwrap();
        enc.set_cursor_position(Position { x: 4, y: 1 }).unwrap();
        enc.show_cursor().unwrap();
        enc.flush().unwrap();
        let bytes = enc.take().unwrap();
        assert!(bytes.starts_with(b"\x1b[?2026h"));
        assert!(bytes.ends_with(FRAME_END));
        let t = replay(&bytes, 5, 10);
        assert_eq!(t.rows(), ["hi", "", "가", "", ""]);
        assert_eq!(t.cells[2][3], "가");
        assert_eq!(t.cursor, (1, 4));
        assert!(t.cursor_shown);
    }

    #[test]
    fn a_cell_after_one_that_is_not_printable_ascii_is_positioned_again() {
        let mut enc = Encoder::new(size(1, 6));
        let (heart, x) = (plain("\u{2764}\u{fe0f}"), plain("X"));
        assert_eq!(heart.cell_width(), 2);
        let bytes = frame(&mut enc, &[(0, 0, &heart), (2, 0, &x)]);
        let t = replay(&bytes, 1, 6);
        assert_eq!(t.cells[0][0], "\u{2764}\u{fe0f}");
        assert_eq!(t.cells[0][2], "X");
    }

    #[test]
    fn an_emoji_drawn_over_text_stays_on_screen() {
        for emoji in [
            "\u{231a}\u{fe0f}",
            "\u{2764}\u{fe0f}",
            "\u{2705}\u{fe0f}",
            "가",
        ] {
            for wide in [false, true] {
                let mut term = Terminal::new(Encoder::new(size(1, 6))).unwrap();
                let mut t = Term::new(1, 6);
                if wide {
                    t = t.with_wide_emoji();
                }
                for text in ["abcd".to_string(), format!("{emoji}X")] {
                    term.draw(|f| {
                        f.buffer_mut().set_string(0, 0, &text, Style::default());
                    })
                    .unwrap();
                    let bytes = term.backend_mut().take().unwrap();
                    t.feed(&bytes);
                    term.backend_mut().put_back(bytes);
                }
                let row = t.rows().remove(0);
                assert_eq!(t.cells[0][0], emoji, "{emoji} wide={wide}: {row:?}");
                assert_eq!(t.cells[0][2], "X", "{emoji} wide={wide}: {row:?}");
                assert!(
                    !row.contains(['a', 'b', 'c', 'd']),
                    "{emoji} wide={wide}: {row:?}"
                );
            }
        }
    }

    #[test]
    fn a_cluster_a_terminal_draws_wider_than_its_columns_hides_no_text() {
        let r = REPLACEMENT;
        let mut wrong = Vec::new();
        for (frames, want) in [
            (
                &["zzremove", "\u{1f44d}\u{1f3fd}remove", "okremove"][..],
                &["zzremove", &format!("{r}remove"), "okremove"][..],
            ),
            (&["\u{231a}\u{fe0e}BCDEF"], &[&format!("{r}BCDEF")]),
            (
                &["ABCDEF", "\u{1780}\u{17d2}\u{1780}BCDEF"],
                &["ABCDEF", &format!("{r}BCDEF")],
            ),
            (
                &["ABCDEF", "\u{16d63}\u{16d67}BCDEF"],
                &["ABCDEF", &format!("{r}BCDEF")],
            ),
        ] {
            let mut term = Terminal::new(Encoder::new(size(1, 12))).unwrap();
            let mut t = Term::new(1, 12);
            for (text, want) in frames.iter().zip(want) {
                term.draw(|f| {
                    assert!(place_row(f.buffer_mut(), 0, 0, 12, text, Style::default()).whole);
                })
                .unwrap();
                let bytes = term.backend_mut().take().unwrap();
                t.feed(&bytes);
                term.backend_mut().put_back(bytes);
                if t.row(0) != *want {
                    wrong.push((*text, t.row(0)));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_symbol_drawn_wider_than_its_cells_is_written_as_the_replacement() {
        let (thumb, x) = (plain("\u{1f44d}\u{1f3fd}"), plain("x"));
        assert_eq!(thumb.cell_width(), 2);
        let mut enc = Encoder::new(size(1, 8));
        let t = replay(&frame(&mut enc, &[(0, 0, &thumb), (2, 0, &x)]), 1, 8);
        assert_eq!(t.cells[0][..3], [REPLACEMENT, REPLACEMENT, "x"]);
    }

    #[test]
    fn a_run_of_printable_ascii_is_positioned_once() {
        let mut enc = Encoder::new(size(2, 10));
        let (a, b, c) = (plain("a"), plain("b"), plain("c"));
        let bytes = frame(&mut enc, &[(2, 1, &a), (3, 1, &b), (4, 1, &c)]);
        assert_eq!(moves(&bytes), [b"\x1b[2;3H"]);
        assert_eq!(replay(&bytes, 2, 10).cells[1][2..5], ["a", "b", "c"]);
        enc.put_back(bytes);
        let e = plain("\u{e9}");
        let bytes = frame(&mut enc, &[(0, 0, &a), (1, 0, &e), (2, 0, &b)]);
        assert_eq!(moves(&bytes), [&b"\x1b[1;1H"[..], b"\x1b[1;3H"]);
    }

    #[test]
    fn a_symbol_three_columns_wide_is_blanked_across_all_of_them() {
        let mut enc = Encoder::new(size(1, 6));
        let mut t = Term::new(1, 6);
        let letters = ["a", "b", "c", "d"].map(plain);
        let first: Vec<(u16, u16, &Cell)> =
            (0..4).map(|x| (x, 0, &letters[usize::from(x)])).collect();
        let bytes = frame(&mut enc, &first);
        t.feed(&bytes);
        enc.put_back(bytes);
        let (wide, blank, x) = (plain("\u{2764}\u{fe0f}a"), plain(" "), plain("X"));
        assert_eq!(wide.cell_width(), 3);
        t.feed(&frame(
            &mut enc,
            &[(0, 0, &wide), (1, 0, &blank), (2, 0, &blank), (3, 0, &x)],
        ));
        let row = t.row(0);
        assert!(!row.contains(['b', 'c', 'd']), "{row:?}");
        assert_eq!(t.cells[0][3], "X", "{row:?}");
    }

    #[test]
    fn a_cell_drawn_again_in_the_same_frame_replaces_the_first() {
        let mut enc = Encoder::new(size(1, 4));
        let (a, b) = (plain("a"), plain("b"));
        enc.draw([(0, 0, &a)].into_iter()).unwrap();
        let bytes = frame(&mut enc, &[(0, 0, &b)]);
        assert_eq!(replay(&bytes, 1, 4).cells[0][0], "b");
    }

    #[test]
    fn every_colour_and_modifier_has_its_sequence() {
        let colours = [
            (Color::Black, "30", "40"),
            (Color::Red, "31", "41"),
            (Color::Green, "32", "42"),
            (Color::Yellow, "33", "43"),
            (Color::Blue, "34", "44"),
            (Color::Magenta, "35", "45"),
            (Color::Cyan, "36", "46"),
            (Color::Gray, "37", "47"),
            (Color::DarkGray, "90", "100"),
            (Color::LightRed, "91", "101"),
            (Color::LightGreen, "92", "102"),
            (Color::LightYellow, "93", "103"),
            (Color::LightBlue, "94", "104"),
            (Color::LightMagenta, "95", "105"),
            (Color::LightCyan, "96", "106"),
            (Color::White, "97", "107"),
            (Color::Indexed(7), "38;5;7", "48;5;7"),
            (Color::Indexed(255), "38;5;255", "48;5;255"),
            (Color::Rgb(0, 128, 255), "38;2;0;128;255", "48;2;0;128;255"),
        ];
        let modifiers = [
            (Modifier::BOLD, "1"),
            (Modifier::DIM, "2"),
            (Modifier::ITALIC, "3"),
            (Modifier::UNDERLINED, "4"),
            (Modifier::SLOW_BLINK, "5"),
            (Modifier::RAPID_BLINK, "6"),
            (Modifier::REVERSED, "7"),
            (Modifier::HIDDEN, "8"),
            (Modifier::CROSSED_OUT, "9"),
        ];
        let mut cases: Vec<(Style, String)> = Vec::new();
        for (colour, fg, bg) in colours {
            cases.push((Style::new().fg(colour), format!("{fg}m|")));
            cases.push((Style::new().bg(colour), format!("{bg}m|")));
        }
        for (m, code) in modifiers {
            cases.push((Style::new().add_modifier(m), format!("{code}m|")));
        }
        cases.push((
            Style::new().fg(Color::Reset).bg(Color::Reset),
            String::new(),
        ));
        cases.push((
            Style::new()
                .add_modifier(Modifier::all())
                .fg(Color::Rgb(1, 2, 3))
                .bg(Color::Indexed(200)),
            "1;2;3;4;5;6;7;8;9;38;2;1;2;3;48;5;200m|".to_string(),
        ));
        let cols = u16::try_from(cases.len()).unwrap();
        let mut enc = Encoder::new(size(1, cols));
        let cells: Vec<Cell> = cases.iter().map(|(s, _)| cell("x", *s)).collect();
        let at: Vec<(u16, u16, &Cell)> =
            (0..cols).map(|x| (x, 0, &cells[usize::from(x)])).collect();
        let t = replay(&frame(&mut enc, &at), 1, cases.len());
        for (x, (style, want)) in cases.iter().enumerate() {
            assert_eq!(t.styles[0][x], *want, "{style:?}");
        }
    }

    #[test]
    fn a_style_is_written_when_it_changes_and_reset_at_the_end() {
        let mut enc = Encoder::new(size(1, 10));
        let red = Style::new().fg(Color::Red);
        let (a, b, c) = (cell("a", red), plain("b"), plain("c"));
        let bytes = frame(&mut enc, &[(0, 0, &a), (1, 0, &b), (2, 0, &c)]);
        assert_eq!(
            &bytes[..],
            b"\x1b[?2026h\x1b[1;1H\x1b[0;31ma\x1b[0mbc\x1b[0m\x1b[?25l\x1b[?2026l"
        );
        let mut t = replay(&bytes, 1, 10);
        assert_eq!(t.styles[0][..3], ["31m|", "", ""]);
        enc.put_back(bytes);
        let (d, e) = (cell("d", red), cell("e", red));
        for (x, c) in [(4, &e), (3, &d)] {
            let bytes = frame(&mut enc, &[(x, 0, c)]);
            t.feed(&bytes);
            enc.put_back(bytes);
        }
        assert_eq!(t.styles[0][3..5], ["31m|", "31m|"]);
    }

    #[test]
    fn a_refused_symbol_is_written_as_the_replacement_at_its_width() {
        let family = plain("\u{1f468}\u{200d}\u{1f469}");
        assert_eq!(family.cell_width(), 2);
        let refused = [
            plain("\u{1b}"),
            plain("\u{7f}"),
            plain("\n"),
            plain("a\u{202e}"),
        ];
        let mut cells: Vec<(u16, u16, &Cell)> =
            (0..4).map(|x| (x, 0, &refused[usize::from(x)])).collect();
        cells.push((4, 0, &family));
        let mut enc = Encoder::new(size(1, 8));
        let t = replay(&frame(&mut enc, &cells), 1, 8);
        assert_eq!(t.cells[0][..6], [REPLACEMENT; 6]);
    }

    #[test]
    fn a_cell_that_measures_nothing_is_written_as_the_replacement() {
        let (mark, empty, x) = (plain("\u{301}"), plain(""), plain("x"));
        let mut enc = Encoder::new(size(1, 8));
        let t = replay(
            &frame(&mut enc, &[(0, 0, &x), (1, 0, &mark), (2, 0, &empty)]),
            1,
            8,
        );
        assert_eq!(t.cells[0][..3], ["x", REPLACEMENT, REPLACEMENT]);
    }

    fn worst(rows: u16, cols: u16) -> (Encoder, Zeroizing<Vec<u8>>, usize, *const u8) {
        let symbol = format!("a{}", "\u{20d0}".repeat(5));
        assert_eq!(symbol.len(), CELL_BYTES);
        let all = Modifier::all();
        let a = cell(
            &symbol,
            Style::new()
                .add_modifier(all)
                .fg(Color::Rgb(255, 255, 255))
                .bg(Color::Rgb(254, 254, 254)),
        );
        let b = cell(
            &symbol,
            Style::new()
                .add_modifier(all)
                .fg(Color::Rgb(254, 254, 254))
                .bg(Color::Rgb(255, 255, 255)),
        );
        let mut enc = Encoder::new(size(rows, cols));
        let buf = enc.frame.as_ref().unwrap();
        let (cap, ptr) = (buf.capacity(), buf.as_ptr());
        let shown = enc.size().unwrap();
        enc.clear().unwrap();
        let (a, b) = (&a, &b);
        let cells = (0..shown.height).flat_map(|y| {
            (0..shown.width).map(move |x| (x, y, if (x + y) % 2 == 0 { a } else { b }))
        });
        enc.draw(cells).unwrap();
        enc.set_cursor_position(Position {
            x: shown.width - 1,
            y: shown.height - 1,
        })
        .unwrap();
        enc.show_cursor().unwrap();
        enc.flush().unwrap();
        let bytes = enc.take().unwrap();
        (enc, bytes, cap, ptr)
    }

    #[test]
    fn the_worst_frame_at_the_clamp_fits_without_growing() {
        for (rows, cols) in [(MAX_ROWS, MAX_COLS), (600, 2000)] {
            let (enc, bytes, cap, ptr) = worst(rows, cols);
            assert_eq!(enc.size().unwrap(), Size::new(MAX_COLS, MAX_ROWS));
            assert_eq!(bytes.capacity(), cap);
            assert_eq!(bytes.as_ptr(), ptr);
            assert_eq!(cap, frame_capacity(size(MAX_ROWS, MAX_COLS)));
            let seqs = sequences(&bytes);
            let style = seqs
                .iter()
                .filter(|s| s.ends_with(b"m"))
                .map(|s| s.len())
                .max();
            assert_eq!(style, Some(STYLE_BYTES));
            assert_eq!(moves(&bytes).last().unwrap(), b"\x1b[512;1024H");
            assert_eq!(MOVE_BYTES, b"\x1b[512;1024H".len());
            let head = b"\x1b[?2026h\x1b[2J";
            let tail = b"\x1b[0m\x1b[512;1024H\x1b[?25h\x1b[?2026l";
            assert!(bytes.starts_with(head) && bytes.ends_with(tail));
            assert_eq!(head.len() + tail.len(), FRAME_BYTES);
        }
    }

    #[test]
    fn a_buffer_of_the_frames_length_holds_it_and_one_byte_less_is_refused() {
        let (a, ga) = (cell("a", Style::new().fg(Color::Rgb(1, 2, 3))), plain("가"));
        let cells = [(0, 0, &a), (1, 1, &ga)];
        let want = frame(&mut Encoder::new(size(2, 4)), &cells);
        let mut enc =
            Encoder::with_frame(size(2, 4), Zeroizing::new(Vec::with_capacity(want.len())));
        assert_eq!(frame(&mut enc, &cells), want);

        let mut enc = Encoder::with_frame(
            size(2, 4),
            Zeroizing::new(Vec::with_capacity(want.len() - 1)),
        );
        let buf = enc.frame.as_ref().unwrap();
        let (cap, ptr) = (buf.capacity(), buf.as_ptr());
        let drawn = enc
            .draw(cells.iter().copied())
            .and_then(|()| enc.hide_cursor())
            .and_then(|()| enc.flush());
        assert_eq!(drawn, Err(EncodeError::Overflow));
        let buf = enc.frame.as_ref().unwrap();
        assert!(buf.is_empty());
        assert_eq!((buf.capacity(), buf.as_ptr()), (cap, ptr));
        assert!(enc.take().is_none());
    }

    #[test]
    fn a_frame_is_refused_at_every_length_short_of_it() {
        let (a, ga) = (cell("a", Style::new().fg(Color::Red)), plain("가"));
        let cells = [(0, 0, &a), (1, 1, &ga)];
        let encode = |enc: &mut Encoder| {
            enc.clear()
                .and_then(|()| enc.draw(cells.iter().copied()))
                .and_then(|()| enc.show_cursor())
                .and_then(|()| enc.flush())
        };
        let mut enc = Encoder::new(size(2, 4));
        encode(&mut enc).unwrap();
        let want = enc.take().unwrap();
        for cap in 0..want.len() {
            let mut enc = Encoder::with_frame(size(2, 4), Zeroizing::new(Vec::with_capacity(cap)));
            assert_eq!(encode(&mut enc), Err(EncodeError::Overflow), "{cap}");
            assert!(enc.frame.as_ref().unwrap().is_empty(), "{cap}");
            assert_eq!(enc.frame.as_ref().unwrap().capacity(), cap);
            let again = enc.clear();
            assert!(
                again.is_ok() || enc.frame.as_ref().unwrap().is_empty(),
                "{cap}"
            );
        }
    }

    #[test]
    fn abandoning_a_frame_wipes_it_and_the_next_starts_clean() {
        let mut enc = Encoder::new(size(1, 4));
        let (a, b) = (plain("a"), plain("b"));
        enc.draw([(0, 0, &a)].into_iter()).unwrap();
        enc.abandon();
        assert!(enc.frame.as_ref().unwrap().is_empty());
        let bytes = frame(&mut enc, &[(1, 0, &b)]);
        assert!(!bytes.contains(&b'a'));
        let t = replay(&bytes, 1, 4);
        assert_eq!((t.row(0).as_str(), t.cells[0][1].as_str()), ("b", "b"));
    }

    #[test]
    fn a_clear_drops_what_the_frame_held_and_other_clears_are_refused() {
        let mut enc = Encoder::new(size(2, 6));
        let (a, b, c) = (plain("a"), plain("b"), plain("c"));
        enc.draw([(0, 0, &a), (1, 0, &b)].into_iter()).unwrap();
        enc.clear().unwrap();
        let bytes = frame(&mut enc, &[(2, 0, &c)]);
        assert!(
            !bytes.contains(&b'a') && !bytes.contains(&b'b'),
            "{bytes:?}"
        );
        assert_eq!(bytes.windows(4).filter(|w| *w == b"\x1b[2J").count(), 1);
        let mut t = Term::new(2, 6);
        t.cells[1][0] = "z".into();
        t.feed(&bytes);
        assert_eq!(t.rows(), ["c", ""]);
        assert_eq!(t.cells[0][2], "c");

        enc.put_back(bytes);
        enc.clear_region(ClearType::All).unwrap();
        let bytes = frame(&mut enc, &[]);
        assert_eq!(bytes.windows(4).filter(|w| *w == b"\x1b[2J").count(), 1);
        enc.put_back(bytes);
        for other in [
            ClearType::AfterCursor,
            ClearType::BeforeCursor,
            ClearType::CurrentLine,
            ClearType::UntilNewLine,
        ] {
            assert_eq!(
                enc.clear_region(other),
                Err(EncodeError::Unsupported),
                "{other}"
            );
        }
    }

    #[test]
    fn size_and_cursor_are_answered_from_state_and_write_nothing() {
        let mut enc = Encoder::new(size(600, 2000));
        assert_eq!(enc.size().unwrap(), Size::new(1024, 512));
        assert_eq!(
            enc.window_size().unwrap(),
            WindowSize {
                columns_rows: Size::new(1024, 512),
                pixels: Size::new(0, 0),
            }
        );
        assert_eq!(enc.get_cursor_position().unwrap(), Position::ORIGIN);
        enc.set_cursor_position(Position { x: 3, y: 4 }).unwrap();
        enc.hide_cursor().unwrap();
        enc.show_cursor().unwrap();
        assert_eq!(enc.get_cursor_position().unwrap(), Position { x: 3, y: 4 });
        assert!(enc.take().is_none());
        assert!(enc.frame.as_ref().unwrap().is_empty());
        enc.resize(size(24, 80));
        assert_eq!(enc.size().unwrap(), Size::new(80, 24));
    }

    #[test]
    fn a_cell_outside_the_window_is_refused() {
        let (x, ga) = (plain("x"), plain("가"));
        for (at, c) in [((10, 0), &x), ((0, 5), &x), ((9, 0), &ga)] {
            let mut enc = Encoder::new(size(5, 10));
            enc.draw([(0, 0, &x)].into_iter()).unwrap();
            assert_eq!(
                enc.draw([(at.0, at.1, c)].into_iter()),
                Err(EncodeError::Outside),
                "{at:?}"
            );
            assert!(enc.frame.as_ref().unwrap().is_empty(), "{at:?}");
        }
        let mut enc = Encoder::new(size(5, 10));
        let bytes = frame(&mut enc, &[(8, 4, &ga)]);
        assert_eq!(replay(&bytes, 5, 10).cells[4][8], "가");
    }

    #[test]
    fn nothing_is_encoded_while_the_buffer_is_away() {
        let mut enc = Encoder::new(size(2, 4));
        let a = plain("a");
        enc.draw([(0, 0, &a)].into_iter()).unwrap();
        enc.flush().unwrap();
        assert!(!enc.busy());
        assert_eq!(enc.draw([(0, 0, &a)].into_iter()), Err(EncodeError::Busy));
        assert_eq!(enc.clear(), Err(EncodeError::Busy));
        assert_eq!(enc.flush(), Err(EncodeError::Busy));
        let bytes = enc.take().unwrap();
        assert!(enc.busy());
        assert!(enc.take().is_none());
        assert_eq!(enc.draw([(0, 0, &a)].into_iter()), Err(EncodeError::Busy));
        assert_eq!(enc.clear(), Err(EncodeError::Busy));
        assert_eq!(enc.flush(), Err(EncodeError::Busy));
        enc.hide_cursor().unwrap();
        enc.show_cursor().unwrap();
        enc.set_cursor_position(Position { x: 1, y: 1 }).unwrap();
        enc.put_back(bytes);
        assert!(!enc.busy());
        assert!(enc.frame.as_ref().unwrap().is_empty());
        let bytes = frame(&mut enc, &[(1, 1, &a)]);
        let t = replay(&bytes, 2, 4);
        assert!(!t.cursor_shown);
        assert_eq!(
            (t.rows(), t.cells[1][1].as_str()),
            (vec!["".to_string(), "a".to_string()], "a")
        );
    }

    #[test]
    fn a_window_with_no_rows_or_columns_is_only_the_frame_controls() {
        let x = plain("x");
        for (rows, cols) in [(0, 0), (0, 10), (10, 0)] {
            let mut enc = Encoder::new(size(rows, cols));
            assert_eq!(enc.frame.as_ref().unwrap().capacity(), FRAME_BYTES);
            assert_eq!(
                enc.draw([(0, 0, &x)].into_iter()),
                Err(EncodeError::Outside)
            );
            enc.clear().unwrap();
            enc.set_cursor_position(Position::ORIGIN).unwrap();
            enc.show_cursor().unwrap();
            enc.flush().unwrap();
            let bytes = enc.take().unwrap();
            assert!(bytes.len() <= FRAME_BYTES, "{rows}x{cols}");
            assert_eq!(&bytes[..], b"\x1b[?2026h\x1b[2J\x1b[0m\x1b[?25l\x1b[?2026l");
        }
    }

    #[test]
    fn a_larger_window_gets_a_larger_buffer_and_a_smaller_one_keeps_it() {
        let a = plain("a");
        let mut enc = Encoder::new(size(24, 80));
        enc.resize(size(60, 200));
        let bytes = frame(&mut enc, &[(199, 59, &a)]);
        assert!(bytes.capacity() >= frame_capacity(size(60, 200)));
        let ptr = bytes.as_ptr();
        enc.put_back(bytes);
        enc.resize(size(24, 80));
        let bytes = frame(&mut enc, &[(0, 0, &a)]);
        assert_eq!(bytes.as_ptr(), ptr);
        enc.resize(size(60, 200));
        enc.put_back(Zeroizing::new(Vec::with_capacity(16)));
        assert!(enc.frame.as_ref().unwrap().capacity() >= frame_capacity(size(60, 200)));
        drop(bytes);
    }

    #[test]
    fn encode_errors_say_what_failed() {
        for (e, want) in [
            (EncodeError::Overflow, "the frame does not fit its buffer"),
            (EncodeError::Busy, "the frame buffer is in use"),
            (EncodeError::Outside, "a cell lies outside the window"),
            (
                EncodeError::Unsupported,
                "only the whole screen can be cleared",
            ),
        ] {
            assert_eq!(e.to_string(), want);
        }
    }

    #[test]
    fn the_capacity_is_the_frame_controls_and_each_cell_at_its_worst() {
        assert_eq!(frame_capacity(size(24, 80)), 159_401);
        assert_eq!(frame_capacity(size(60, 200)), 996_041);
        assert_eq!(frame_capacity(size(MAX_ROWS, MAX_COLS)), 43_515_945);
        assert_eq!(frame_capacity(size(u16::MAX, u16::MAX)), 43_515_945);
        assert_eq!(frame_capacity(size(0, 80)), FRAME_BYTES);
    }
}
