use super::encode::{EncodeError, Encoder};
use super::place::unsure;
use crate::screen::term::{Session, TermError, TerminalSize, Writer, Written, UNLOAD};
use nix::errno::Errno;
use ratatui::backend::Backend;
use ratatui::buffer::Buffer;
use ratatui::layout::Position;
use ratatui::Terminal;
use std::hash::{DefaultHasher, Hash, Hasher};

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

/// How a written frame stands against the window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Shown {
    Whole,
    /// The window changed size, or was returned to, since the frame was drawn.
    Changed,
    /// The window's size could not be read.
    Unknown,
}

/// The session's screen, drawn by Ratatui and written by the session's
/// [`Writer`] one frame at a time.
pub(crate) struct Screen {
    terminal: Terminal<Encoder>,
    writer: Writer,
    /// The window the encoder draws for.
    size: TerminalSize,
    enter_owed: bool,
    /// What a console is sent after the modes; empty on any other terminal.
    colours: Vec<u8>,
    /// The frame with the writer follows the modes.
    entering: bool,
    redraw_owed: bool,
    /// A hash of the last frame's rows that hold a symbol terminals may draw differently.
    unsure: u64,
}

impl Screen {
    pub(crate) fn open(session: &Session) -> Result<Screen, ScreenError> {
        let size = session.size()?;
        let terminal = Terminal::new(Encoder::new(size))?;
        Ok(Screen {
            terminal,
            writer: session.writer()?,
            size,
            enter_owed: false,
            colours: Vec::new(),
            entering: false,
            redraw_owed: true,
            unsure: 0,
        })
    }

    /// Draws a frame and hands it to the writer; `false`, drawing nothing,
    /// while the writer still holds the last one. `render` returns where the
    /// cursor shows, if it does.
    pub(crate) fn draw(
        &mut self,
        render: impl FnOnce(&mut Buffer) -> Option<Position>,
    ) -> Result<bool, ScreenError> {
        if self.busy() {
            return Ok(false);
        }
        if let Err(e) = self.send(render) {
            self.redraw_owed = true;
            return Err(e);
        }
        self.entering = self.enter_owed;
        self.enter_owed = false;
        self.redraw_owed = false;
        Ok(true)
    }

    /// `Terminal::draw`'s steps, with the choice to send every cell made once
    /// the frame is known.
    fn send(
        &mut self,
        render: impl FnOnce(&mut Buffer) -> Option<Position>,
    ) -> Result<(), ScreenError> {
        self.terminal.current_buffer_mut().reset();
        self.terminal.autoresize()?;
        let buf = self.terminal.current_buffer_mut();
        let cursor = render(buf);
        let unsure = unsure_rows(buf);
        if self.redraw_owed || self.unsure != unsure {
            self.terminal.clear()?;
        }
        self.unsure = unsure;
        self.terminal.flush()?;
        let encoder = self.terminal.backend_mut();
        match cursor {
            Some(at) => {
                encoder.set_cursor_position(at)?;
                encoder.show_cursor()?;
            }
            None => encoder.hide_cursor()?,
        }
        encoder.flush()?;
        let frame = encoder.take().ok_or(EncodeError::Busy)?;
        self.terminal.swap_buffers();
        let enter = self.enter_owed.then(|| self.colours.clone());
        Ok(self.writer.send(enter, frame)?)
    }

    pub(crate) fn busy(&self) -> bool {
        self.terminal.backend().busy()
    }

    /// Waits for the writer to be done with its frame, and says whether the
    /// window shows it as drawn. A size that changed is taken, signalled or
    /// not; after any answer but [`Shown::Whole`] the next frame draws every cell.
    pub(crate) async fn written(&mut self, session: &Session) -> Result<Shown, ScreenError> {
        let written = self
            .writer
            .written()
            .await
            .ok_or(TermError::Write(Errno::EIO))?;
        self.returned(written)?;
        let size = session.size();
        match size {
            Ok(size) if size != self.size => self.take(size),
            Ok(_) | Err(_) => {}
        }
        Ok(match (self.redraw_owed, size) {
            (true, _) => Shown::Changed,
            (false, Ok(_)) => Shown::Whole,
            (false, Err(_)) => {
                self.redraw_owed = true;
                Shown::Unknown
            }
        })
    }

    fn returned(&mut self, Written { frame, result }: Written) -> Result<(), ScreenError> {
        self.terminal.backend_mut().put_back(frame);
        let entering = std::mem::take(&mut self.entering);
        result.map_err(|e| {
            self.enter_owed |= entering;
            self.redraw_owed = true;
            TermError::Write(e).into()
        })
    }

    /// The next frame draws every cell, after `load` when a console needs one.
    /// A console that was given a palette and needs none now gets its own back.
    pub(crate) fn wear(&mut self, load: Option<Vec<u8>>) {
        match load {
            Some(load) => self.colours = load,
            None if self.colours.is_empty() => {}
            None => self.colours = UNLOAD.to_vec(),
        }
        self.enter_owed |= !self.colours.is_empty();
        self.blank();
    }

    /// Takes the window's size again; the next frame clears and draws every
    /// cell. A size that cannot be read is returned and the old one kept.
    pub(crate) fn resize(&mut self, session: &Session) -> Result<(), ScreenError> {
        match session.size() {
            Ok(size) => {
                self.take(size);
                Ok(())
            }
            Err(e) => {
                self.blank();
                Err(e.into())
            }
        }
    }

    /// Draws the next frame for `size`, clearing and sending every cell.
    fn take(&mut self, size: TerminalSize) {
        self.blank();
        self.size = size;
        self.terminal.backend_mut().resize(size);
    }

    /// After [`Session::suspend`] or [`Session::reenter`]: the next frame
    /// follows the modes and draws every cell.
    pub(crate) fn reentered(&mut self, session: &Session) -> Result<(), ScreenError> {
        self.enter_owed = true;
        self.resize(session)
    }

    /// Resets both of Ratatui's cell buffers, so neither holds the last frame;
    /// the next one draws every cell.
    fn blank(&mut self) {
        self.redraw_owed = true;
        self.terminal.current_buffer_mut().reset();
        self.terminal.swap_buffers();
    }
}

/// A hash of the rows of `buf` that hold a symbol terminals may draw differently.
/// With autowrap off such a symbol can only cover cells of its own row.
fn unsure_rows(buf: &Buffer) -> u64 {
    let mut hasher = DefaultHasher::new();
    let width = usize::from(buf.area.width).max(1);
    for (y, row) in buf.content.chunks(width).enumerate() {
        if row.iter().any(|cell| unsure(cell.symbol())) {
            (y, row).hash(&mut hasher);
        }
    }
    hasher.finish()
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.blank();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::term::{ENTER, LEAVE, LEAVE_WAIT};
    use crate::screen::testing::{
        modes, one_session, pty, resumed, stopped, stopped_restored_then_continued, Child, Model,
        Pty, Term, CHILD, FRAME_END, JOB, PROMPTLY, WAIT,
    };
    use crate::screen::tui::encode::frame_capacity;
    use crate::screen::tui::place::place_row;
    use nix::sys::signal::{kill, Signal};
    use nix::sys::termios::{tcgetattr, tcsetattr, SetArg};
    use nix::sys::wait::WaitStatus;
    use ratatui::buffer::Cell;
    use ratatui::style::Style;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const BEGIN: &[u8] = b"\x1b[?2026h";
    /// Row 3 written over in full, and text from column 61 that no row reaches.
    const SCRIBBLE: &[u8] = b"\x1b[?2026h\x1b[3;1HXXXXXXXX\x1b[3;61Hjunk\x1b[?2026l";
    const TUI_CHILD: &str = "screen::tui::screen::tests::tui_child";
    const CONSOLE_CHILD: &str = "screen::tui::screen::tests::console_child";
    const GONE_CHILD: &str = "screen::tui::screen::tests::gone_child";
    const LOAD: &[u8] = b"\x1b]P013111c\x1b]P7e9e6f2";
    /// A console is left in this order: its colours, a clear, the modes.
    const LEFT_CLEAN: &[u8] = b"\x1b[0m\x1b]R\x1b[H\x1b[2J\x1b[?2026l\x1b[?1007l";
    /// A console left again once a panic was reported: no clear.
    const LEFT_AGAIN: &[u8] = b"\x1b[0m\x1b]R\x1b[?2026l\x1b[?1007l";

    fn text(y: u16, word: &str) -> String {
        format!("{y:02}가-{word}")
    }

    /// Every row of the frame, placed with [`place_row`]; row 1 reversed.
    fn painter(word: &str) -> impl FnOnce(&mut Buffer) -> Option<Position> + '_ {
        move |buf| {
            let area = buf.area;
            for y in 0..area.height {
                let style = if y == 1 {
                    Style::new().reversed()
                } else {
                    Style::new()
                };
                let placed = place_row(buf, 0, y, area.width, &text(y, word), style);
                assert!(placed.whole);
            }
            None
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

    fn shown(rt: &tokio::runtime::Runtime, session: &Session, screen: &mut Screen) -> Shown {
        rt.block_on(async { tokio::time::timeout(WAIT, screen.written(session)).await })
            .expect("the writer finished within 10 s")
            .unwrap()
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
        assert_eq!(shown(&rt, &session, &mut screen), Shown::Whole);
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
            assert_eq!(
                shown(&self.rt, &self.session, &mut self.screen),
                Shown::Whole
            );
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
        assert_eq!(
            shown(&open.rt, &open.session, &mut open.screen),
            Shown::Changed
        );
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
        assert_eq!(
            shown(&open.rt, &open.session, &mut open.screen),
            Shown::Whole
        );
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
        child(None);
    }

    #[test]
    #[ignore = "the child process of the console's stop and continue test"]
    fn console_child() {
        child(Some(LOAD.to_vec()));
    }

    #[test]
    #[ignore = "the child process that ends before it draws again"]
    fn gone_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let session = Session::enter().unwrap();
        let mut screen = Screen::open(&session).unwrap();
        screen.wear(Some(LOAD.to_vec()));
        assert!(screen.draw(painter("row")).unwrap());
        assert_eq!(shown(&runtime(), &session, &mut screen), Shown::Whole);
        assert!(session.suspend().unwrap());
        assert!(session.suspend().unwrap());
    }

    fn child(load: Option<Vec<u8>>) {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let rt = runtime();
        let session = Session::enter().unwrap();
        let mut screen = Screen::open(&session).unwrap();
        screen.wear(load);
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
                    assert_eq!(shown(&rt, &session, &mut screen), Shown::Whole);
                    assert!(session.suspend().unwrap());
                    screen.reentered(&session).unwrap();
                    assert!(screen.draw(painter("row")).unwrap());
                }
                0x04 => break,
                _ => {}
            }
        }
        if screen.busy() {
            shown(&rt, &session, &mut screen);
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

    fn count(bytes: &[u8], what: &[u8]) -> usize {
        bytes.windows(what.len()).filter(|at| *at == what).count()
    }

    #[test]
    fn a_console_is_given_its_palette_before_the_frame_and_its_own_back_on_leaving() {
        let _one = one_session();
        let mut open = opened();
        open.screen.wear(Some(LOAD.to_vec()));
        let from = open.model.fed;
        open.draw_shown("two");
        assert!(open.pty.out.seen[from..].starts_with(&[ENTER, LOAD].concat()));
        assert!(open.model.term.loaded);
        assert_eq!(open.model.term.rows(), expected(24, "two"));
        let fed = open.model.fed;
        open.draw_shown("row");
        let once = &open.pty.out.seen[fed..];
        assert_eq!(count(once, LOAD), 0, "the palette was loaded again");
        let Open {
            mut pty,
            mut model,
            session,
            screen,
            ..
        } = open;
        drop(screen);
        drop(session);
        assert!(
            pty.out.wait_for(LEFT_CLEAN),
            "the console was not left clean"
        );
        model.catch_up(&pty);
        assert!(!model.term.loaded);
        assert!(model.term.rows().iter().all(String::is_empty));
    }

    #[test]
    fn a_console_that_goes_back_to_its_own_colours_gets_them_before_the_frame() {
        let _one = one_session();
        let mut open = opened();
        open.screen.wear(Some(LOAD.to_vec()));
        open.draw_shown("two");
        open.screen.wear(None);
        open.draw_shown("row");
        assert!(!open.model.term.loaded);
        assert_eq!(open.model.term.rows(), expected(24, "row"));
        open.close();
    }

    #[test]
    fn a_terminal_given_no_palette_is_left_wiped_and_sent_no_colour() {
        let _one = one_session();
        let mut open = opened();
        open.screen.wear(None);
        open.draw_shown("two");
        let Open {
            mut pty,
            session,
            screen,
            ..
        } = open;
        drop(screen);
        drop(session);
        assert!(pty.out.wait_for(LEAVE));
        pty.out.arriving_within(Duration::from_millis(100));
        assert_eq!(count(&pty.out.seen, b"\x1b]"), 0);
        let wiped = b"\x1b[0m\x1b[H\x1b[2J";
        assert!(pty.out.seen.ends_with(&[FRAME_END, wiped, LEAVE].concat()));
    }

    #[test]
    fn a_console_is_left_clean_before_a_stop_and_loaded_again_after_it() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, CONSOLE_CHILD, JOB);
        let from = pty.out.upto().len();
        pty.type_keys(b"\x1a");
        stopped_restored_then_continued(&mut pty, &child, &before);
        let since = &pty.out.upto()[from..];
        assert_eq!(count(since, LEFT_CLEAN), 1);
        assert_eq!(count(since, &[ENTER, LOAD].concat()), 1);
        child.leave(&pty);
        assert!(pty.out.wait_for(LEFT_CLEAN));
    }

    #[test]
    fn a_session_stopped_again_or_ended_before_it_redraws_leaves_the_shells_screen_alone() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, GONE_CHILD, JOB);
        let stopped = Some(WaitStatus::Stopped(child.pid, Signal::SIGSTOP));
        assert_eq!(child.status(WAIT), stopped);
        assert!(pty.out.wait_for(LEAVE));
        kill(child.pid, Signal::SIGCONT).unwrap();
        assert_eq!(child.status(WAIT), stopped);
        assert_eq!(modes(&pty.slave), before);
        kill(child.pid, Signal::SIGCONT).unwrap();
        child.exits();
        assert_eq!(modes(&pty.slave), before);
        pty.out.arriving_within(Duration::from_millis(100));
        let after = &pty.out.seen[pty.out.upto().len()..];
        assert_eq!(count(after, b"\x1b"), 0, "written on the shell's screen");
    }

    /// Panics on a thread of its own, with the session's hook the only one heard.
    fn panic_elsewhere() {
        let _ = std::thread::spawn(|| panic!("a network task")).join();
    }

    #[test]
    fn a_panic_leaves_a_console_clean_once_and_a_late_frame_is_not_written() {
        let _one = one_session();
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let mut open = opened();
        open.screen.wear(Some(LOAD.to_vec()));
        open.draw_shown("two");
        panic_elsewhere();
        let late = open.screen.draw(painter("one")).unwrap();
        let Open {
            mut pty,
            session,
            screen,
            ..
        } = open;
        drop(screen);
        drop(session);
        std::panic::set_hook(original);
        assert!(late);
        assert!(pty.out.wait_for(LEFT_CLEAN));
        assert!(pty.out.wait_for(b"\x1b[?1049l"));
        let at = pty.out.upto().len();
        pty.out.arriving_within(Duration::from_millis(300));
        assert_eq!(pty.out.seen.len(), at, "written after the panic's restore");
    }

    #[test]
    fn a_palette_a_panic_overtook_is_taken_back_when_its_frame_ends() {
        let _one = one_session();
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let mut open = opened();
        stopped(&open.pty);
        open.screen.wear(Some(LOAD.to_vec()));
        // The writer clears this once it has begun the frame.
        open.session.away().store(true, Ordering::SeqCst);
        let drawn = open.screen.draw(painter("two")).unwrap();
        let deadline = Instant::now() + WAIT;
        while open.session.away().load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let begun = !open.session.away().load(Ordering::SeqCst);
        panic_elsewhere();
        let ended = open.session.is_ended();
        resumed(&open.pty);
        let Open {
            mut pty, session, ..
        } = open;
        drop(session);
        std::panic::set_hook(original);
        assert!(drawn && begun && ended);
        assert!(pty.out.wait_for(LOAD), "the frame was never written");
        assert!(pty.out.wait_for(LEFT_AGAIN), "the palette was left");
        pty.out.arriving_within(Duration::from_millis(300));
        let after = &pty.out.seen[pty.out.upto().len()..];
        assert_eq!(count(after, b"\x1b]P"), 0);
    }

    #[test]
    fn a_stalled_terminal_blocks_no_draw_and_its_frame_arrives_whole() {
        let _one = one_session();
        let mut open = opened();
        stopped(&open.pty);
        let at = Instant::now();
        let first = open.screen.draw(painter("one")).unwrap();
        let first_took = at.elapsed();
        let at = Instant::now();
        let second = open.screen.draw(painter("two")).unwrap();
        let second_took = at.elapsed();
        resumed(&open.pty);
        assert!(first, "the first frame was not handed over");
        assert!(!second, "a frame was drawn while the writer held one");
        assert!(first_took < PROMPTLY && second_took < PROMPTLY);
        assert_eq!(
            shown(&open.rt, &open.session, &mut open.screen),
            Shown::Whole
        );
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
        stopped(&pty);
        assert!(screen.draw(painter("one")).unwrap());
        let (tx, left) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = runtime();
            if screen.busy()
                && rt
                    .block_on(async {
                        tokio::time::timeout(LEAVE_WAIT, screen.written(&session)).await
                    })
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
        resumed(&pty);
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
        let drawn = open.screen.draw(|buf| {
            painter("one")(buf);
            buf[(70, 0)].set_symbol(&long);
            None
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
    fn a_window_that_shrank_unnoticed_is_not_reported_shown() {
        let _one = one_session();
        let mut open = opened();
        assert!(open.screen.draw(painter("one")).unwrap());
        open.pty.set_size(10, 20);
        assert_eq!(
            shown(&open.rt, &open.session, &mut open.screen),
            Shown::Changed
        );
        open.close();
    }

    #[test]
    fn a_window_that_reports_no_size_is_unknown_unless_a_redraw_is_owed() {
        let _one = one_session();
        let mut open = opened();
        assert!(open.screen.draw(painter("one")).unwrap());
        open.pty.set_size(0, 0);
        assert_eq!(
            shown(&open.rt, &open.session, &mut open.screen),
            Shown::Unknown
        );
        open.model.frame(&mut open.pty);
        assert!(open.screen.draw(painter("two")).unwrap());
        assert!(open.screen.resize(&open.session).is_err());
        assert_eq!(
            shown(&open.rt, &open.session, &mut open.screen),
            Shown::Changed
        );
        open.model.frame(&mut open.pty);
        open.pty.set_size(24, 80);
        open.close();
    }

    #[test]
    fn the_modes_lost_with_a_failed_write_are_owed_again() {
        let _one = one_session();
        let mut open = opened();
        open.screen.reentered(&open.session).unwrap();
        for (result, owed) in [(Err(Errno::EIO), true), (Ok(()), false)] {
            assert!(open.screen.draw(painter("one")).unwrap());
            let written = open
                .rt
                .block_on(async { tokio::time::timeout(WAIT, open.screen.writer.written()).await })
                .expect("the writer finished within 10 s")
                .expect("the writer is running");
            let frame = written.frame;
            let failed = open.screen.returned(Written { frame, result }).is_err();
            assert_eq!((failed, open.screen.enter_owed), (owed, owed));
        }
        open.close();
    }

    #[test]
    fn a_blank_and_a_resize_empty_both_cell_buffers_and_owe_a_redraw() {
        let _one = one_session();
        let mut open = opened();
        for resize in [false, true] {
            if resize {
                open.screen.resize(&open.session).unwrap();
            } else {
                open.screen.blank();
            }
            let current = open.screen.terminal.current_buffer_mut();
            assert!(current.content.iter().all(|c| *c == Cell::EMPTY));
            assert!(open.screen.redraw_owed);
            open.screen.redraw_owed = false;
            open.model.term = Term::new(24, 80);
            open.draw_shown("row");
            assert_eq!(open.model.term.rows(), expected(24, "row"), "{resize}");
        }
        open.close();
    }

    /// Columns glibc, tmux 3.5 or Vim 9.1 gives, and `unicode-width` does not.
    const DRAWN: &[(char, usize)] = &[
        ('\u{9be}', 1),
        ('\u{bbe}', 1),
        ('\u{302e}', 2),
        ('\u{1f1f0}', 2),
        ('\u{1f1f7}', 2),
    ];
    /// Columns GNU screen's older table gives, and `widest_char` leaves out.
    const UNKNOWN: &[(char, usize)] = &[('\u{b82}', 1), ('\u{301}', 1), ('\u{2d7f}', 0)];

    fn drawn(term: Term, frames: &[&str]) -> Vec<String> {
        let _one = one_session();
        let mut open = opened();
        open.model.term = term;
        open.screen.redraw_owed = true;
        let mut rows = Vec::new();
        for text in frames {
            let sent = open.screen.draw(|buf| {
                assert!(place_row(buf, 0, 0, 80, text, Style::new()).whole);
                None
            });
            assert!(sent.unwrap());
            assert_eq!(
                shown(&open.rt, &open.session, &mut open.screen),
                Shown::Whole
            );
            open.model.frame(&mut open.pty);
            rows.push(open.model.term.row(0));
        }
        open.close();
        rows
    }

    #[test]
    fn a_cluster_drawn_wider_than_ratatui_measures_hides_nothing_and_leaves_nothing() {
        for cluster in [
            "\u{995}\u{9be}",
            "\u{b95}\u{bbe}",
            "\u{ac00}\u{302e}",
            "\u{1f1f0}\u{1f1f7}",
            "\u{1f44d}\u{1f3fd}",
            "\u{231a}\u{fe0e}",
            "\u{1780}\u{17d2}\u{1780}",
            "\u{16d63}\u{16d67}",
        ] {
            let text = format!("{cluster}BCDEFG");
            let rows = drawn(Term::new(24, 80).drawing(DRAWN), &["ABCDEFGH", &text, "x"]);
            let packed = rows[1].replace(' ', "");
            assert_eq!([&rows[0], &packed, &rows[2]], ["ABCDEFGH", &text, "x"]);
        }
    }

    #[test]
    fn a_mark_no_table_lists_never_hides_the_text_after_it() {
        for cluster in ["\u{b95}\u{b82}", "e\u{301}"] {
            let text = format!("{cluster}1000");
            let rows = drawn(
                Term::new(24, 80).drawing(UNKNOWN),
                &["A1000", &text, "x1000", "x"],
            );
            assert!(rows[1].ends_with("1000"), "{rows:?}");
            assert_eq!(rows[2..], ["x1000", "x"]);
        }
    }

    #[test]
    fn a_character_joined_to_the_one_before_leaves_nothing_of_the_last_frame() {
        let rows = drawn(
            Term::new(24, 80).drawing(UNKNOWN),
            &["abcd", "ab\u{200b}\u{2d7f}e"],
        );
        assert_eq!(rows[1], "ab\u{fffd}\u{2d7f}e");
    }

    #[test]
    fn a_frame_every_terminal_draws_alike_sends_only_what_changed() {
        let _one = one_session();
        let mut open = opened();
        let at = open.pty.out.upto().len();
        open.draw_shown("raw");
        let sent = &open.pty.out.upto()[at..];
        assert!(!sent.windows(4).any(|w| w == b"\x1b[2J"));
        assert_eq!(sent.iter().filter(|b| **b == b'a').count(), 24);
        assert_eq!(sent.iter().filter(|b| **b == b'r').count(), 0);
        open.close();
    }

    #[test]
    fn only_a_row_holding_a_symbol_terminals_draw_apart_clears_when_it_changes() {
        let _one = one_session();
        let mut open = opened();
        let mut cleared = |rows: &[(u16, &str)]| {
            let at = open.pty.out.upto().len();
            let sent = open.screen.draw(|buf| {
                for (y, text) in rows {
                    assert!(place_row(buf, 0, *y, 80, text, Style::new()).whole);
                }
                None
            });
            assert!(sent.unwrap());
            assert_eq!(
                shown(&open.rt, &open.session, &mut open.screen),
                Shown::Whole
            );
            assert!(open.pty.out.wait_for(FRAME_END));
            open.pty.out.upto()[at..]
                .windows(4)
                .any(|w| w == b"\x1b[2J")
        };
        let marked = "ae\u{301}b";
        for (rows, clears, why) in [
            (&[(5, marked), (10, "one")][..], true, "the symbol arrives"),
            (&[(5, marked), (10, "two")], false, "another row changes"),
            (&[(5, marked), (10, "two")], false, "nothing changes"),
            (
                &[(5, "ae\u{301}c"), (10, "two")],
                true,
                "a cell of its row changes",
            ),
            (&[(4, "ae\u{301}c"), (10, "two")], true, "its row scrolls"),
            (
                &[(4, "aec"), (10, "two")],
                true,
                "the symbol leaves the row",
            ),
            (&[(4, "aec"), (10, "three")], false, "no row holds one"),
        ] {
            assert_eq!(cleared(rows), clears, "{why}");
        }
        open.close();
    }

    #[test]
    fn the_cursor_shows_where_the_frame_puts_it_and_hides_without_one() {
        let _one = one_session();
        let mut open = opened();
        assert!(!open.model.term.cursor_shown);
        for at in [Some(Position { x: 7, y: 3 }), None] {
            assert!(open.screen.draw(|_| at).unwrap());
            assert_eq!(
                shown(&open.rt, &open.session, &mut open.screen),
                Shown::Whole
            );
            open.model.frame(&mut open.pty);
            assert_eq!(open.model.term.cursor_shown, at.is_some());
            if at.is_some() {
                assert_eq!(open.model.term.cursor, (3, 7));
            }
        }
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
