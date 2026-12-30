use super::encode::{EncodeError, Encoder};
use crate::screen::term::{Session, TermError, Writer, Written};
use nix::errno::Errno;
use ratatui::{Frame, Terminal};

#[derive(Debug)]
pub(crate) enum ScreenError {
    Term(TermError),
    Encode(EncodeError),
}

impl std::fmt::Display for ScreenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScreenError::Term(e) => write!(f, "{e}"),
            ScreenError::Encode(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ScreenError {}

impl From<TermError> for ScreenError {
    fn from(e: TermError) -> ScreenError {
        ScreenError::Term(e)
    }
}

impl From<EncodeError> for ScreenError {
    fn from(e: EncodeError) -> ScreenError {
        ScreenError::Encode(e)
    }
}

/// The session's screen, drawn by Ratatui and written by the session's
/// [`Writer`] one frame at a time.
pub(crate) struct Screen {
    terminal: Terminal<Encoder>,
    writer: Writer,
    enter_owed: bool,
    redraw_owed: bool,
}

impl Screen {
    pub(crate) fn open(session: &Session) -> Result<Screen, ScreenError> {
        let terminal = Terminal::new(Encoder::new(session.size()?))?;
        Ok(Screen {
            terminal,
            writer: session.writer()?,
            enter_owed: false,
            redraw_owed: true,
        })
    }

    /// Draws a frame and hands it to the writer; `false`, drawing nothing,
    /// while the writer still holds the last one.
    pub(crate) fn draw(
        &mut self,
        render: impl FnOnce(&mut Frame<'_>),
    ) -> Result<bool, ScreenError> {
        if self.busy() {
            return Ok(false);
        }
        if let Err(e) = self.send(render) {
            self.redraw_owed = true;
            return Err(e);
        }
        self.enter_owed = false;
        self.redraw_owed = false;
        Ok(true)
    }

    fn send(&mut self, render: impl FnOnce(&mut Frame<'_>)) -> Result<(), ScreenError> {
        if self.redraw_owed {
            self.terminal.current_buffer_mut().reset();
            self.terminal.clear()?;
        }
        self.terminal.draw(render)?;
        let frame = self
            .terminal
            .backend_mut()
            .take()
            .ok_or(EncodeError::Busy)?;
        Ok(self.writer.send(self.enter_owed, frame)?)
    }

    pub(crate) fn busy(&self) -> bool {
        self.terminal.backend().busy()
    }

    /// Waits for the writer to be done with its frame: `false` when a resize
    /// or a return to the terminal came after the frame was sent.
    pub(crate) async fn written(&mut self) -> Result<bool, ScreenError> {
        let written = self
            .writer
            .written()
            .await
            .ok_or(TermError::Write(Errno::EIO))?;
        self.returned(written)
    }

    fn returned(&mut self, Written { frame, result }: Written) -> Result<bool, ScreenError> {
        self.terminal.backend_mut().put_back(frame);
        if let Err(e) = result {
            self.redraw_owed = true;
            return Err(TermError::Write(e).into());
        }
        Ok(!self.redraw_owed)
    }

    /// Takes the window's size again; the next frame clears and draws every
    /// cell. A size that cannot be read is returned and the old one kept.
    pub(crate) fn resize(&mut self, session: &Session) -> Result<(), ScreenError> {
        self.blank();
        self.redraw_owed = true;
        let size = session.size()?;
        self.terminal.backend_mut().resize(size);
        Ok(())
    }

    /// After [`Session::suspend`] or [`Session::reenter`]: the next frame
    /// follows the modes and draws every cell.
    pub(crate) fn reentered(&mut self, session: &Session) -> Result<(), ScreenError> {
        self.enter_owed = true;
        self.resize(session)
    }

    /// Resets both of Ratatui's cell buffers, so neither holds the last frame.
    pub(crate) fn blank(&mut self) {
        self.terminal.current_buffer_mut().reset();
        self.terminal.swap_buffers();
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.blank();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::frame::TerminalSize;
    use crate::screen::term::{ENTER, LEAVE, LEAVE_WAIT};
    use crate::screen::testing::{
        modes, one_session, pty, resumed, stopped, stopped_restored_then_continued, Child, Pty,
        Term, CHILD, FRAME_END, JOB, PROMPTLY, WAIT,
    };
    use crate::screen::tui::encode::frame_capacity;
    use crate::screen::tui::place::place_row;
    use nix::sys::termios::{tcgetattr, tcsetattr, SetArg};
    use ratatui::buffer::Cell;
    use ratatui::style::Style;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const BEGIN: &[u8] = b"\x1b[?2026h";
    /// Row 3 written over in full, and text from column 61 that no row reaches.
    const SCRIBBLE: &[u8] = b"\x1b[?2026h\x1b[3;1HXXXXXXXX\x1b[3;61Hjunk\x1b[?2026l";
    const OVER_ROW_3: &[u8] = b"\x1b[?2026h\x1b[3;1HXXXXXXXX\x1b[?2026l";
    const TUI_CHILD: &str = "screen::tui::screen::tests::tui_child";

    fn text(y: u16, word: &str) -> String {
        format!("{y:02}가-{word}")
    }

    /// Every row of the frame, placed with [`place_row`]; row 1 reversed.
    fn painter(word: &str) -> impl FnOnce(&mut Frame<'_>) + '_ {
        move |frame| {
            let area = frame.area();
            for y in 0..area.height {
                let style = if y == 1 {
                    Style::new().reversed()
                } else {
                    Style::new()
                };
                let placed = place_row(frame.buffer_mut(), 0, y, area.width, &text(y, word), style);
                assert!(placed.whole);
            }
        }
    }

    fn expected(rows: u16, word: &str) -> Vec<String> {
        (0..rows).map(|y| text(y, word)).collect()
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn shown(rt: &tokio::runtime::Runtime, screen: &mut Screen) -> bool {
        rt.block_on(async { tokio::time::timeout(WAIT, screen.written()).await })
            .expect("the writer finished within 10 s")
            .unwrap()
    }

    /// The terminal as the bytes the pty has given so far draw it.
    struct Model {
        term: Term,
        fed: usize,
    }

    impl Model {
        fn new(rows: usize, cols: usize) -> Model {
            Model {
                term: Term::new(rows, cols),
                fed: 0,
            }
        }

        fn frame(&mut self, pty: &mut Pty) {
            assert!(pty.out.wait_for(FRAME_END), "no frame within 10 s");
            self.catch_up(pty);
        }

        fn catch_up(&mut self, pty: &Pty) {
            let upto = pty.out.upto();
            self.term.feed(&upto[self.fed..]);
            self.fed = upto.len();
        }
    }

    struct Open {
        pty: Pty,
        before: crate::screen::testing::Mode,
        cooked: nix::sys::termios::Termios,
        session: Session,
        screen: Screen,
        model: Model,
        rt: tokio::runtime::Runtime,
    }

    /// A session and its screen on a 24 by 80 pty, the first frame shown.
    fn opened() -> Open {
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let cooked = tcgetattr(&pty.slave).unwrap();
        let session = Session::enter_on(pty.slave(), pty.slave()).unwrap();
        let mut screen = Screen::open(&session).unwrap();
        let rt = runtime();
        let mut model = Model::new(24, 80);
        assert!(screen.draw(painter("row")).unwrap());
        assert!(screen.busy(), "the frame was not handed to the writer");
        assert!(shown(&rt, &mut screen));
        model.frame(&mut pty);
        assert_eq!(model.term.rows(), expected(24, "row"));
        Open {
            pty,
            before,
            cooked,
            session,
            screen,
            model,
            rt,
        }
    }

    impl Open {
        fn draw_shown(&mut self, word: &str) {
            assert!(self.screen.draw(painter(word)).unwrap());
            assert!(self.screen.busy(), "the frame was not handed to the writer");
            assert!(shown(&self.rt, &mut self.screen));
            self.model.frame(&mut self.pty);
        }

        fn close(self) {
            let Open {
                mut pty,
                before,
                session,
                screen,
                ..
            } = self;
            drop(screen);
            drop(session);
            assert!(pty.out.wait_for(LEAVE), "the modes were never left");
            assert_eq!(modes(&pty.slave), before);
        }
    }

    #[test]
    fn a_frame_reaches_the_terminal_through_the_writer() {
        let _one = one_session();
        let open = opened();
        assert!(open.pty.out.seen.starts_with(ENTER));
        open.close();
    }

    #[test]
    fn a_resize_clears_and_sends_every_cell_at_the_new_size() {
        let _one = one_session();
        let mut open = opened();
        open.model.term.feed(SCRIBBLE);
        open.pty.set_size(30, 100);
        open.screen.resize(&open.session).unwrap();
        open.model.term.resize(30, 100);
        open.draw_shown("row");
        assert_eq!(open.model.term.rows(), expected(30, "row"));
        open.close();
    }

    #[test]
    fn a_frame_overtaken_by_a_resize_is_not_reported_shown() {
        let _one = one_session();
        let mut open = opened();
        assert!(open.screen.draw(painter("one")).unwrap());
        open.screen.resize(&open.session).unwrap();
        assert!(!shown(&open.rt, &mut open.screen));
        open.model.frame(&mut open.pty);
        open.model.term.feed(SCRIBBLE);
        open.draw_shown("two");
        assert_eq!(open.model.term.rows(), expected(24, "two"));
        open.close();
    }

    #[test]
    fn a_terminal_taken_again_gets_enter_then_every_cell() {
        let _one = one_session();
        let mut open = opened();
        tcsetattr(&open.pty.slave, SetArg::TCSANOW, &open.cooked).unwrap();
        assert_eq!(modes(&open.pty.slave), open.before);
        open.model = Model::new(24, 80);
        open.model.fed = open.pty.out.upto().len();
        open.session.reenter().unwrap();
        open.screen.reentered(&open.session).unwrap();
        assert!(open.screen.draw(painter("row")).unwrap());
        assert!(shown(&open.rt, &mut open.screen));
        assert!(open.pty.out.wait_for(FRAME_END));
        assert!(
            open.pty.out.upto()[open.model.fed..].starts_with(ENTER),
            "the frame did not follow the modes"
        );
        open.model.catch_up(&open.pty);
        assert_eq!(open.model.term.rows(), expected(24, "row"));
        assert_ne!(modes(&open.pty.slave), open.before);
        open.draw_shown("two");
        assert_eq!(open.model.term.rows(), expected(24, "two"));
        open.close();
    }

    #[test]
    #[ignore = "the child process of the stop and continue test"]
    fn tui_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let rt = runtime();
        let session = Session::enter().unwrap();
        let mut screen = Screen::open(&session).unwrap();
        assert!(screen.draw(painter("row")).unwrap());
        let mut key = [0u8; 1];
        loop {
            match nix::unistd::read(session.input(), &mut key) {
                Ok(1) => {}
                Err(Errno::EINTR) => continue,
                other => panic!("the terminal could not be read: {other:?}"),
            }
            match key[0] {
                0x1a => {
                    assert!(shown(&rt, &mut screen));
                    assert!(session.suspend().unwrap());
                    screen.reentered(&session).unwrap();
                    assert!(screen.draw(painter("row")).unwrap());
                }
                0x04 => break,
                _ => {}
            }
        }
        if screen.busy() {
            shown(&rt, &mut screen);
        }
    }

    #[test]
    fn ctrl_z_restores_the_terminal_stops_and_a_continue_redraws_everything() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, TUI_CHILD, JOB);
        let from = pty.out.upto().len();
        pty.type_keys(b"\x1a");
        stopped_restored_then_continued(&mut pty, &child, &before);
        let mut term = Term::new(24, 80);
        term.feed(&pty.out.upto()[from..]);
        assert_eq!(term.rows(), expected(24, "row"));
        child.leave(&pty);
        assert!(pty.out.wait_for(LEAVE));
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn a_stalled_terminal_blocks_no_draw_and_its_frame_arrives_whole() {
        let _one = one_session();
        let mut open = opened();
        let filled = stopped(&open.pty);
        let at = Instant::now();
        let first = open.screen.draw(painter("one")).unwrap();
        let first_took = at.elapsed();
        let at = Instant::now();
        let second = open.screen.draw(painter("two")).unwrap();
        let second_took = at.elapsed();
        resumed(&open.pty, filled);
        assert!(first, "the first frame was not handed over");
        assert!(!second, "a frame was drawn while the writer held one");
        assert!(first_took < PROMPTLY && second_took < PROMPTLY);
        assert!(shown(&open.rt, &mut open.screen));
        assert!(open.pty.out.wait_for(FRAME_END));
        let since = &open.pty.out.upto()[open.model.fed..];
        let begin = since
            .windows(BEGIN.len())
            .position(|w| w == BEGIN)
            .expect("a frame");
        assert!(
            since[..begin].iter().all(|b| *b == b'.'),
            "the frame was cut by other output"
        );
        open.model.fed += begin;
        open.model.catch_up(&open.pty);
        assert_eq!(open.model.term.rows(), expected(24, "one"));
        open.draw_shown("three");
        assert_eq!(open.model.term.rows(), expected(24, "three"));
        open.close();
    }

    #[test]
    fn leaving_while_a_frame_is_stalled_restores_termios_at_once() {
        let _one = one_session();
        let Open {
            pty,
            before,
            session,
            mut screen,
            ..
        } = opened();
        let filled = stopped(&pty);
        assert!(screen.draw(painter("one")).unwrap());
        let (tx, left) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = runtime();
            if screen.busy()
                && rt
                    .block_on(async { tokio::time::timeout(LEAVE_WAIT, screen.written()).await })
                    .is_err()
            {
                session.restore_termios_only();
            }
            drop(screen);
            drop(session);
            let _ = tx.send(());
        });
        let left = left.recv_timeout(PROMPTLY);
        let after = modes(&pty.slave);
        resumed(&pty, filled);
        assert!(left.is_ok(), "leaving waited on the stopped output");
        assert_eq!(after, before, "the terminal was left raw");
    }

    #[test]
    fn a_panic_while_drawing_restores_the_terminal() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let at_panic = Arc::new(Mutex::new(None));
        let (probe, record) = (pty.slave(), Arc::clone(&at_panic));
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |_| {
            *record.lock().unwrap() = Some(modes(&probe));
        }));
        let session = Session::enter_on(pty.slave(), pty.slave()).unwrap();
        let mut screen = Screen::open(&session).unwrap();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            screen.draw(|_| panic!("while drawing"))
        }));
        drop(screen);
        drop(session);
        std::panic::set_hook(original);
        assert!(unwound.is_err(), "the frame was never drawn");
        assert_eq!(
            at_panic.lock().unwrap().take(),
            Some(before.clone()),
            "the terminal was still raw when the panic was reported"
        );
        assert!(pty.out.wait_for(LEAVE), "the modes were never left");
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn a_write_that_failed_is_followed_by_a_clear_and_every_cell() {
        let _one = one_session();
        let mut open = opened();
        assert!(open.screen.draw(painter("one")).unwrap());
        let written = open
            .rt
            .block_on(async { tokio::time::timeout(WAIT, open.screen.writer.written()).await })
            .expect("the writer finished within 10 s")
            .expect("the writer is running");
        let failed = open.screen.returned(Written {
            frame: written.frame,
            result: Err(Errno::EIO),
        });
        assert!(
            matches!(failed, Err(ScreenError::Term(TermError::Write(Errno::EIO)))),
            "{failed:?}"
        );
        open.model.frame(&mut open.pty);
        open.model.term.feed(SCRIBBLE);
        open.draw_shown("one");
        assert_eq!(open.model.term.rows(), expected(24, "one"));
        open.close();
    }

    #[test]
    fn a_frame_that_does_not_fit_is_wiped_and_the_next_one_is_whole() {
        let _one = one_session();
        let mut open = opened();
        let capacity = frame_capacity(TerminalSize { rows: 24, cols: 80 });
        let long = format!("a{}", "\u{301}".repeat(capacity / 2 + 1));
        let drawn = open.screen.draw(|frame| {
            painter("one")(frame);
            frame.buffer_mut()[(70, 0)].set_symbol(&long);
        });
        assert!(
            matches!(drawn, Err(ScreenError::Encode(EncodeError::Overflow))),
            "{drawn:?}"
        );
        assert_eq!(open.pty.out.arriving_within(Duration::from_millis(500)), 0);
        assert!(!open.screen.busy());
        open.draw_shown("one");
        assert_eq!(open.model.term.rows(), expected(24, "one"));
        open.close();
    }

    #[test]
    fn blanking_empties_both_cell_buffers() {
        let _one = one_session();
        let mut open = opened();
        open.draw_shown("one");
        open.screen.blank();
        assert!(open
            .screen
            .terminal
            .current_buffer_mut()
            .content
            .iter()
            .all(|c| *c == Cell::EMPTY));
        open.model.term.feed(OVER_ROW_3);
        open.draw_shown("one");
        assert_eq!(open.model.term.rows(), expected(24, "one"));
        open.close();
    }

    #[test]
    fn every_screen_error_reads_as_a_sentence() {
        for (e, said) in [
            (
                ScreenError::Term(TermError::Write(Errno::EIO)),
                TermError::Write(Errno::EIO).to_string(),
            ),
            (
                ScreenError::Encode(EncodeError::Overflow),
                EncodeError::Overflow.to_string(),
            ),
        ] {
            assert_eq!(e.to_string(), said);
        }
    }
}
