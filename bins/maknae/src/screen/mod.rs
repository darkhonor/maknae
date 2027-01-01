//! The session screen (#630), over `maknae-client`'s conversation: key decoding,
//! the line editor, reports as Markdown, rows and which of them were drawn, escaping, wrapping, the
//! viewport, the Ratatui screen and the terminal driver, with the plain-line
//! reader and writer for a session without a terminal.
pub(crate) mod editor;
pub(crate) mod escape;
pub(crate) mod keys;
pub(crate) mod markdown;
pub(crate) mod plain;
pub(crate) mod rows;
pub(crate) mod run;
pub(crate) mod term;
pub(crate) mod tui;
pub(crate) mod viewport;
pub(crate) mod wrap;

use nix::errno::Errno;
use std::os::fd::{BorrowedFd, OwnedFd};
use term::TermError;
use tui::theme::Look;

/// A descriptor of the session's own for `fd`; a failure is reported as `err`.
pub(crate) fn dup(fd: BorrowedFd<'_>, err: fn(Errno) -> TermError) -> Result<OwnedFd, TermError> {
    fd.try_clone_to_owned()
        .map_err(|e| err(Errno::from_raw(e.raw_os_error().unwrap_or(0))))
}

/// The connection, as the header names it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HeaderState {
    LoginEnded,
    Unreachable,
    Unreadable,
    Clock,
    Connecting,
    Connected,
}

/// What the header is worded from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Summary {
    pub state: HeaderState,
    /// The agents the person may task, while the last agent list was complete.
    pub agents: Option<usize>,
    /// The open tasks, once every listed agent's tasks were read.
    pub tasks: Option<usize>,
    pub held: usize,
    /// Reports at the kernel, behind `/inbox`.
    pub inbox: usize,
    /// Reports read and waiting for room in the conversation.
    pub reports_waiting: usize,
    pub notice_waiting: bool,
    /// The counts are as last known.
    pub stale: bool,
    /// A complete, current agent list gave no agent a report.
    pub nothing_waiting: bool,
}

/// Where Enter would send what is typed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Aimed {
    Nobody,
    /// It names no listed agent, or a task number no agent owns.
    Unknown,
    /// `/stop all`: every agent.
    All,
    /// A command that gives no agent anything.
    Command,
    Agent {
        name: String,
        /// The agent's standing when it is not enrolled.
        standing: Option<&'static str>,
        /// A request sent now would be given to it.
        sends: bool,
    },
}

/// A list drawn above the input: `/tasks` or `/agents`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Listing {
    pub title: String,
    pub rows: Vec<ListRow>,
    /// What follows "n more" when rows are left out.
    pub more: &'static str,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct ListRow {
    pub mark: Option<RowMark>,
    pub text: String,
}

/// A task row's indicator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RowMark {
    Held,
    /// The spinner's frame.
    Running(char),
    Still,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MenuItem {
    pub name: String,
    pub help: String,
}

/// The screen's caller: what its header, pill, input and list are worded
/// from, which commands a `/` offers, and what Tab adds.
pub(crate) trait Commands {
    fn summary(&self) -> Summary;
    fn menu(&self, prefix: &str) -> Vec<MenuItem>;
    fn aim(&self, line: &str) -> Aimed;
    fn listing(&self) -> Option<Listing>;
    /// What the next frame is drawn in.
    fn look(&self) -> Look;
    /// The agents with reports behind `/inbox`, in list order.
    fn waiting(&self) -> Vec<(String, u32)>;
    fn complete(&self, line: &str) -> Option<String>;
    /// Every agent's name, by `Who`.
    fn names(&self) -> &[String];
}

/// What Tab adds to `line`, a `/` command begun with no white space typed
/// yet: the rest and a space when one of `commands` matches, else what every
/// match shares.
pub(crate) fn complete<'n>(
    line: &str,
    commands: impl IntoIterator<Item = &'n str>,
) -> Option<String> {
    if !line.starts_with('/') || line.contains(char::is_whitespace) {
        return None;
    }
    let mut found = commands.into_iter().filter(|name| name.starts_with(line));
    let first = found.next()?;
    let mut shared = first;
    let mut several = false;
    for name in found {
        several = true;
        let common = shared
            .char_indices()
            .zip(name.chars())
            .find(|((_, a), b)| a != b)
            .map_or(shared.len().min(name.len()), |((at, _), _)| at);
        shared = &shared[..common];
    }
    let rest = &shared[line.len()..];
    if several {
        return (!rest.is_empty()).then(|| rest.into());
    }
    Some(format!("{rest} "))
}

#[cfg(test)]
mod tests {
    use super::complete;

    #[test]
    fn tab_completes_only_a_command_begun_at_the_start_of_the_line() {
        let commands = ["/help", "/tasks", "/stop", "/status"];
        for (line, want) in [
            ("", None),
            ("h", None),
            ("x/he", None),
            ("/", None),
            ("/he", Some("lp ")),
            ("/s", Some("t")),
            ("/st", None),
            ("/sto", Some("p ")),
            ("/help", Some(" ")),
            ("/help x", None),
            ("/nope", None),
        ] {
            assert_eq!(complete(line, commands), want.map(String::from), "{line:?}");
        }
        assert_eq!(complete("@j", ["@jin"]), None);
        assert_eq!(complete("/", ["/지민", "/지수"]), Some("지".into()));
    }
}

#[cfg(test)]
pub(crate) mod testing {
    #![allow(clippy::disallowed_methods)]
    use crate::screen::term::{write_all, ENTER, LEAVE};
    use nix::errno::Errno;
    use nix::fcntl::OFlag;
    use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
    use nix::sys::signal::{kill, Signal};
    use nix::sys::termios::{
        tcflow, tcgetattr, tcsetattr, ControlFlags, FlowArg, InputFlags, LocalFlags, OutputFlags,
        SetArg,
    };
    use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
    use nix::unistd::Pid;
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    pub(crate) const WAIT: Duration = Duration::from_secs(10);
    pub(crate) const PROMPTLY: Duration = Duration::from_secs(3);
    pub(crate) const FRAME_END: &[u8] = b"\x1b[?2026l";

    /// A terminal with autowrap off that accepts only the sequences Maknae
    /// writes, and panics on anything else.
    #[derive(Debug, PartialEq, Eq, Clone)]
    pub(crate) struct Term {
        pub(crate) cells: Vec<Vec<String>>,
        pub(crate) styles: Vec<Vec<String>>,
        pub(crate) cursor: (usize, usize),
        pub(crate) cursor_shown: bool,
        spans: Vec<Vec<u8>>,
        emoji_wide: bool,
        wider: &'static [(char, usize)],
        in_frame: bool,
        style: String,
        last_cell: Option<(usize, usize)>,
        at_end: bool,
        pending: Vec<u8>,
        /// A palette is loaded, as on a console.
        pub(crate) loaded: bool,
    }

    const HEAD: u8 = 1;
    const WIDE: u8 = 2;
    const TAIL: u8 = 0;

    impl Term {
        pub(crate) fn new(rows: usize, cols: usize) -> Term {
            Term {
                cells: vec![vec![String::new(); cols]; rows],
                styles: vec![vec![String::new(); cols]; rows],
                cursor: (0, 0),
                cursor_shown: true,
                spans: vec![vec![HEAD; cols]; rows],
                emoji_wide: false,
                wider: &[],
                in_frame: false,
                style: String::new(),
                last_cell: None,
                at_end: false,
                pending: Vec::new(),
                loaded: false,
            }
        }

        /// A terminal that draws a character followed by U+FE0F two columns
        /// wide, as tmux does.
        pub(crate) fn with_wide_emoji(mut self) -> Term {
            self.emoji_wide = true;
            self
        }

        /// A terminal that draws each of these characters in the columns given.
        pub(crate) fn drawing(mut self, wider: &'static [(char, usize)]) -> Term {
            self.wider = wider;
            self
        }

        pub(crate) fn row(&self, r: usize) -> String {
            self.cells[r].concat().trim_end().to_string()
        }

        /// The row as a person reads it: a cell nothing was drawn in is blank.
        fn read(&self, r: usize) -> String {
            let drawn = self.cells[r].iter().zip(&self.spans[r]);
            let row: String = drawn
                .map(|(cell, span)| match (cell.as_str(), *span) {
                    ("", HEAD | WIDE) => " ",
                    (cell, _) => cell,
                })
                .collect();
            row.trim_end().to_string()
        }

        pub(crate) fn rows(&self) -> Vec<String> {
            (0..self.cells.len()).map(|r| self.row(r)).collect()
        }

        /// Takes the next bytes the terminal receives; a sequence or a
        /// character cut between two calls is completed by the next.
        pub(crate) fn feed(&mut self, bytes: &[u8]) {
            let mut buf = std::mem::take(&mut self.pending);
            buf.extend_from_slice(bytes);
            let mut at = 0;
            while let Some(n) = self.unit(&buf[at..]) {
                at += n;
            }
            buf.drain(..at);
            self.pending = buf;
        }

        /// A window made larger, as a terminal does it: what was drawn stays put.
        pub(crate) fn resize(&mut self, rows: usize, cols: usize) {
            for grid in [&mut self.cells, &mut self.styles] {
                grid.resize(rows, Vec::new());
                for row in grid.iter_mut() {
                    row.resize(cols, String::new());
                }
            }
            self.spans.resize(rows, Vec::new());
            for row in &mut self.spans {
                row.resize(cols, HEAD);
            }
            self.cursor = (self.cursor.0.min(rows - 1), self.cursor.1.min(cols - 1));
            self.last_cell = None;
            self.at_end = false;
        }

        fn rows_cols(&self) -> (usize, usize) {
            (self.cells.len(), self.cells.first().map_or(0, Vec::len))
        }

        fn unit(&mut self, bytes: &[u8]) -> Option<usize> {
            let first = *bytes.first()?;
            if first == 0x1b {
                if bytes.len() < 2 {
                    return None;
                }
                if bytes[1] == b']' {
                    let end = match bytes.get(2)? {
                        b'R' => 3,
                        b'P' => 10,
                        other => panic!("foreign ESC]{other}"),
                    };
                    let digits = bytes.get(3..end)?;
                    assert!(digits.iter().all(u8::is_ascii_hexdigit), "{digits:?}");
                    self.loaded = end == 10;
                    return Some(end);
                }
                assert_eq!(bytes[1], b'[', "foreign escape");
                let end = bytes[2..].iter().position(|b| (0x40..=0x7e).contains(b))? + 2;
                let seq = std::str::from_utf8(&bytes[2..=end]).expect("utf-8 sequence");
                self.sequence(seq);
                return Some(end + 1);
            }
            let head = &bytes[..bytes.len().min(4)];
            let text = match std::str::from_utf8(head) {
                Ok(s) => s,
                Err(e) if e.valid_up_to() > 0 => {
                    std::str::from_utf8(&head[..e.valid_up_to()]).expect("valid prefix")
                }
                Err(e) if e.error_len().is_none() => return None,
                Err(e) => panic!("not utf-8: {e}"),
            };
            let c = text.chars().next().expect("a character");
            self.text(c);
            Some(c.len_utf8())
        }

        fn sequence(&mut self, seq: &str) {
            let (rows, cols) = self.rows_cols();
            match seq {
                "?2026h" => self.in_frame = true,
                "?2026l" => self.in_frame = false,
                "?25h" => self.cursor_shown = true,
                "?25l" => self.cursor_shown = false,
                "?1049h" | "2J" => self.clear(),
                "?1049l" | "?7l" | "?7h" | "?2004h" | "?2004l" | "?1007h" | "?1007l" => {}
                "0m" => self.style.clear(),
                s if s.starts_with("0;") && s.ends_with('m') => {
                    self.style.clear();
                    self.style.push_str(&s[2..]);
                    self.style.push('|');
                }
                "H" => self.sequence("1;1H"),
                s if s.ends_with('H') => {
                    let (r, c) = s[..s.len() - 1].split_once(';').unwrap();
                    let (r, c): (usize, usize) = (r.parse().unwrap(), c.parse().unwrap());
                    assert!(r >= 1 && r <= rows && c >= 1 && c <= cols, "{s}");
                    self.cursor = (r - 1, c - 1);
                    self.last_cell = None;
                    self.at_end = false;
                }
                s => panic!("foreign sequence ESC[{s}"),
            }
        }

        fn clear(&mut self) {
            let (rows, cols) = self.rows_cols();
            *self = Term {
                cursor: self.cursor,
                cursor_shown: self.cursor_shown,
                emoji_wide: self.emoji_wide,
                wider: self.wider,
                in_frame: self.in_frame,
                style: std::mem::take(&mut self.style),
                pending: std::mem::take(&mut self.pending),
                loaded: self.loaded,
                ..Term::new(rows, cols)
            };
        }

        /// Overwriting either column of a wide character blanks the other.
        fn unlink(&mut self, r: usize, c: usize) {
            let other = match self.spans[r][c] {
                TAIL => c - 1,
                WIDE => c + 1,
                _ => return,
            };
            self.cells[r][other].clear();
            self.styles[r][other].clear();
            self.spans[r][other] = HEAD;
            self.spans[r][c] = HEAD;
        }

        fn text(&mut self, c: char) {
            use unicode_width::UnicodeWidthChar;
            let (_, cols) = self.rows_cols();
            assert!(self.in_frame, "text outside a frame: {c:?}");
            assert!(!c.is_control(), "raw control {c:?}");
            assert!(!maknae_proto::is_display_unsafe(c), "raw unsafe {c:?}");
            let own = self.wider.iter().find(|(wide, _)| *wide == c);
            let w = own.map_or_else(|| c.width().unwrap_or(0), |(_, w)| *w);
            if w == 0 {
                let before = |(r, c): (usize, usize)| Some((r, c.checked_sub(1)?));
                let joined = own.and_then(|_| before(self.cursor));
                let (lr, lc) = self
                    .last_cell
                    .or(joined)
                    .expect("a mark with nothing to attach to");
                self.cells[lr][lc].push(c);
                if c == '\u{fe0f}' && self.emoji_wide && self.spans[lr][lc] == HEAD {
                    assert!(lc + 2 <= cols, "wrote past the row: {c:?} at {lr},{lc}");
                    self.unlink(lr, lc + 1);
                    self.cells[lr][lc + 1].clear();
                    self.styles[lr][lc + 1] = self.styles[lr][lc].clone();
                    self.spans[lr][lc] = WIDE;
                    self.spans[lr][lc + 1] = TAIL;
                    self.advance(lr, lc, 2);
                }
                return;
            }
            let (r, col) = self.cursor;
            assert!(
                !self.at_end && col + w <= cols,
                "wrote past the row: {c:?} at {r},{col}"
            );
            for k in col..col + w {
                self.unlink(r, k);
            }
            self.cells[r][col] = c.to_string();
            self.styles[r][col] = self.style.clone();
            self.spans[r][col] = if w > 1 { WIDE } else { HEAD };
            for k in 1..w {
                self.cells[r][col + k] = String::new();
                self.styles[r][col + k] = self.style.clone();
                self.spans[r][col + k] = TAIL;
            }
            self.last_cell = Some((r, col));
            self.advance(r, col, w);
        }

        fn advance(&mut self, r: usize, col: usize, w: usize) {
            let (_, cols) = self.rows_cols();
            self.at_end = col + w == cols;
            self.cursor = (r, (col + w).min(cols - 1));
        }
    }

    /// The terminal as the bytes the pty has given so far draw it.
    pub(crate) struct Model {
        pub(crate) term: Term,
        pub(crate) fed: usize,
    }

    impl Model {
        pub(crate) fn new(rows: usize, cols: usize) -> Model {
            Model {
                term: Term::new(rows, cols),
                fed: 0,
            }
        }

        pub(crate) fn frame(&mut self, pty: &mut Pty) {
            assert!(pty.out.wait_for(FRAME_END), "no frame within 10 s");
            self.catch_up(pty);
        }

        pub(crate) fn catch_up(&mut self, pty: &Pty) {
            let upto = pty.out.upto();
            self.term.feed(&upto[self.fed..]);
            self.fed = upto.len();
        }

        /// Takes each frame as it ends until the terminal `shows` what is
        /// asked; false once [`WAIT`] has passed.
        pub(crate) fn until(&mut self, pty: &mut Pty, shows: impl Fn(&Term) -> bool) -> bool {
            let deadline = Instant::now() + WAIT;
            loop {
                self.catch_up(pty);
                if shows(&self.term) {
                    return true;
                }
                if Instant::now() >= deadline || !pty.out.wait_for(FRAME_END) {
                    return false;
                }
            }
        }
    }

    /// Whether any row of `term` holds `text`.
    pub(crate) fn showing(text: &str) -> impl Fn(&Term) -> bool + '_ {
        move |term| (0..term.cells.len()).any(|r| term.read(r).contains(text))
    }

    static ONE_SESSION: Mutex<()> = Mutex::new(());

    /// Sessions install a process-wide panic hook, and some tests signal the
    /// whole test process, so every test that does either takes its turn.
    pub(crate) fn one_session() -> MutexGuard<'static, ()> {
        ONE_SESSION.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) type Mode = (InputFlags, OutputFlags, ControlFlags, LocalFlags, Vec<u8>);

    pub(crate) fn modes(fd: impl AsFd) -> Mode {
        let t = tcgetattr(fd).unwrap();
        (
            t.input_flags,
            t.output_flags,
            t.control_flags,
            t.local_flags - LocalFlags::PENDIN,
            t.control_chars.to_vec(),
        )
    }

    pub(crate) struct Output {
        rx: mpsc::Receiver<Vec<u8>>,
        pub(crate) seen: Vec<u8>,
        at: usize,
    }

    impl Output {
        /// Waits up to [`WAIT`] for `needle` after the last match and moves past it.
        pub(crate) fn wait_for(&mut self, needle: &[u8]) -> bool {
            let deadline = Instant::now() + WAIT;
            let mut from = self.at;
            loop {
                if let Some(at) = self.seen[from..]
                    .windows(needle.len())
                    .position(|w| w == needle)
                {
                    self.at = from + at + needle.len();
                    return true;
                }
                from = from.max((self.seen.len() + 1).saturating_sub(needle.len()));
                let left = deadline.saturating_duration_since(Instant::now());
                match self.rx.recv_timeout(left) {
                    Ok(chunk) => self.seen.extend_from_slice(&chunk),
                    Err(_) => return false,
                }
            }
        }

        /// The bytes up to the end of the last match.
        pub(crate) fn upto(&self) -> &[u8] {
            &self.seen[..self.at]
        }

        /// The bytes that arrive within `window`.
        pub(crate) fn arriving_within(&mut self, window: Duration) -> usize {
            let deadline = Instant::now() + window;
            let start = self.seen.len();
            while let Ok(chunk) = self
                .rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                self.seen.extend_from_slice(&chunk);
            }
            self.seen.len() - start
        }
    }

    pub(crate) struct Pty {
        pub(crate) master: OwnedFd,
        pub(crate) slave: OwnedFd,
        pub(crate) out: Output,
        stop: Arc<AtomicBool>,
        drain: Option<JoinHandle<()>>,
    }

    impl Pty {
        /// Closes every descriptor of the master side, as a closed terminal window does.
        pub(crate) fn hang_up(&mut self) -> OwnedFd {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(drain) = self.drain.take() {
                drain.join().unwrap();
            }
            let (spare, _) = nix::unistd::pipe().unwrap();
            std::mem::replace(&mut self.master, spare)
        }

        pub(crate) fn slave(&self) -> OwnedFd {
            self.slave.try_clone().unwrap()
        }

        pub(crate) fn type_keys(&self, keys: &[u8]) {
            nix::unistd::write(&self.master, keys).unwrap();
        }

        pub(crate) fn set_size(&self, rows: u16, cols: u16) {
            let resized = std::process::Command::new("/bin/stty")
                .args(["rows", &rows.to_string(), "cols", &cols.to_string()])
                .stdin(self.slave())
                .status()
                .unwrap();
            assert!(resized.success());
        }
    }

    impl Drop for Pty {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    /// A pseudo-terminal in the cooked mode a shell leaves, its output drained.
    pub(crate) fn pty(rows: u16, cols: u16) -> Pty {
        let size = nix::pty::Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let p = nix::pty::openpty(Some(&size), None).unwrap();
        let mut t = tcgetattr(&p.slave).unwrap();
        t.local_flags
            .insert(LocalFlags::ECHO | LocalFlags::ICANON | LocalFlags::ISIG | LocalFlags::IEXTEN);
        t.input_flags.insert(
            InputFlags::ICRNL
                | InputFlags::IXON
                | InputFlags::BRKINT
                | InputFlags::IGNCR
                | InputFlags::PARMRK,
        );
        t.input_flags.remove(InputFlags::IXANY);
        t.output_flags.insert(OutputFlags::OPOST);
        tcsetattr(&p.slave, SetArg::TCSANOW, &t).unwrap();
        let master = p.master.try_clone().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        let drain = std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while !stopped.load(Ordering::SeqCst) {
                let mut fds = [PollFd::new(master.as_fd(), PollFlags::POLLIN)];
                match poll(&mut fds, PollTimeout::from(50u16)) {
                    Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                    Ok(_) => {}
                    Err(_) => break,
                }
                match nix::unistd::read(&master, &mut chunk) {
                    Ok(n @ 1..) if tx.send(chunk[..n].to_vec()).is_ok() => {}
                    _ => break,
                }
            }
        });
        Pty {
            master: p.master,
            slave: p.slave,
            out: Output {
                rx,
                seen: Vec::new(),
                at: 0,
            },
            stop,
            drain: Some(drain),
        }
    }

    /// Stops the pty's output and fills its queue, so a write to it blocks. The
    /// filler never waits: macOS interleaves two writes that wait together.
    pub(crate) fn stopped(pty: &Pty) {
        tcflow(&pty.slave, FlowArg::TCOOFF).unwrap();
        let filler = nix::fcntl::open(
            &nix::unistd::ttyname(&pty.slave).unwrap(),
            OFlag::O_WRONLY | OFlag::O_NOCTTY | OFlag::O_NONBLOCK,
            nix::sys::stat::Mode::empty(),
        )
        .unwrap();
        assert_eq!(write_all(&filler, &[b'.'; 1 << 20]), Err(Errno::EAGAIN));
    }

    pub(crate) fn resumed(pty: &Pty) {
        tcflow(&pty.slave, FlowArg::TCOON).unwrap();
    }

    pub(crate) const CHILD: &str = "MAKNAE_TEST_SCREEN_CHILD";
    pub(crate) const JOB: &str = "job";
    pub(crate) const ORPHAN: &str = "orphan";

    /// A session in a child process; killed on drop unless it was seen to exit.
    pub(crate) struct Child {
        pub(crate) pid: Pid,
        statuses: mpsc::Receiver<WaitStatus>,
        exited: bool,
    }

    impl Drop for Child {
        fn drop(&mut self) {
            if !self.exited {
                let _ = kill(self.pid, Signal::SIGKILL);
            }
        }
    }

    impl Child {
        /// Runs the ignored test `test` as the child. `JOB`: its own process
        /// group in this session, as a shell runs a job. `ORPHAN`: a session of
        /// its own, which nothing can continue once stopped.
        pub(crate) fn spawn(pty: &mut Pty, test: &str, mode: &str) -> Child {
            use std::os::unix::process::CommandExt;
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--ignored",
                    "--exact",
                    test,
                    "--test-threads=1",
                    "--color=never",
                ])
                .env(CHILD, mode)
                .stdin(pty.slave())
                .stdout(pty.slave());
            if mode == JOB {
                command.process_group(0);
            }
            #[allow(clippy::zombie_processes, reason = "reaped by waitpid below")]
            let child = command.spawn().unwrap();
            let pid = Pid::from_raw(i32::try_from(child.id()).unwrap());
            let (tx, statuses) = mpsc::channel();
            std::thread::spawn(move || loop {
                match waitpid(pid, Some(WaitPidFlag::WUNTRACED)) {
                    Ok(status) => {
                        let last =
                            matches!(status, WaitStatus::Exited(..) | WaitStatus::Signaled(..));
                        if tx.send(status).is_err() || last {
                            break;
                        }
                    }
                    Err(nix::errno::Errno::EINTR) => {}
                    Err(_) => break,
                }
            });
            let child = Child {
                pid,
                statuses,
                exited: false,
            };
            assert!(
                pty.out.wait_for(ENTER),
                "the child never entered the session"
            );
            assert!(pty.out.wait_for(FRAME_END), "no first frame");
            child
        }

        pub(crate) fn status(&self, within: Duration) -> Option<WaitStatus> {
            self.statuses.recv_timeout(within).ok()
        }

        pub(crate) fn leave(self, pty: &Pty) {
            pty.type_keys(b"\x04");
            self.exits();
        }

        pub(crate) fn exits(mut self) {
            assert_eq!(self.status(WAIT), Some(WaitStatus::Exited(self.pid, 0)));
            self.exited = true;
        }
    }

    pub(crate) fn stopped_restored_then_continued(pty: &mut Pty, child: &Child, before: &Mode) {
        assert_eq!(
            child.status(WAIT),
            Some(WaitStatus::Stopped(child.pid, Signal::SIGSTOP))
        );
        assert!(
            pty.out.wait_for(LEAVE),
            "the modes were not left before the stop"
        );
        assert_eq!(&modes(&pty.slave), before);
        kill(child.pid, Signal::SIGCONT).unwrap();
        assert!(pty.out.wait_for(ENTER), "the modes were not entered again");
        assert!(pty.out.wait_for(FRAME_END), "no redraw after SIGCONT");
        assert_ne!(&modes(&pty.slave), before);
    }
}
