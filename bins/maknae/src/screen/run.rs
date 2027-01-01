use super::term::{Readable, Session, TermError, LEAVE_WAIT};
use crate::screen::editor::{EditOutcome, Editor};
use crate::screen::keys::{Decoder, Key};
use crate::screen::rows::Page;
use crate::screen::tui::screen::{Screen, ScreenError, Shown};
use crate::screen::tui::theme::Look;
use crate::screen::tui::view::{Facts, Scene, View};
use crate::screen::viewport::Viewport;
use crate::screen::Commands;
use maknae_client::Conversation;
use maknae_proto::BannerSpec;
use nix::errno::Errno;
use nix::sys::signal::Signal;
use std::os::fd::AsFd;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const READ_BYTES: usize = 4096;
const ESCAPE_WAIT: Duration = Duration::from_millis(100);
const LEAVE_WINDOW: Duration = Duration::from_secs(2);
const SPINNER_TICK: Duration = Duration::from_millis(100);
const CLOCK_TICK: Duration = Duration::from_secs(1);
const NO_SUSPEND: &str = "Ctrl-Z is not available here: nothing could resume a stopped session";

/// How often the caller's [`Caller::tick`] runs: never, each second while
/// something is open, or at the spinner's rate while the task line animates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pace {
    Idle,
    Open,
    Animating,
}

impl Pace {
    fn period(self) -> Option<Duration> {
        match self {
            Pace::Idle => None,
            Pace::Open => Some(CLOCK_TICK),
            Pace::Animating => Some(SPINNER_TICK),
        }
    }
}

/// What a caller's handler did: nothing on screen, something to redraw, or leave.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Step {
    Unchanged,
    Changed,
    Leave,
}

/// The screen's user. The driver owns the conversation and calls these on its
/// one task; the caller's network work runs elsewhere and arrives as events.
pub(crate) trait Caller: Commands {
    type Event: Send + 'static;
    fn pace(&self) -> Pace;
    fn tick(&mut self, conversation: &mut Conversation) -> Step;
    fn event(&mut self, event: Self::Event, conversation: &mut Conversation) -> Step;
    /// An entered line: a request or a `/` command.
    fn submit(&mut self, text: Zeroizing<String>, conversation: &mut Conversation) -> Step;
    /// Ctrl-D on an empty line, or a second Ctrl-C.
    fn leave(&mut self, _conversation: &mut Conversation) -> Step {
        Step::Leave
    }
    /// Esc, or a key that changed the input: an open list closes.
    fn dismiss(&mut self) -> Step {
        Step::Unchanged
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Exit {
    /// `/bye` (a caller's [`Step::Leave`]), Ctrl-D on an empty line, or a second Ctrl-C.
    Bye,
    /// SIGTERM, SIGHUP, SIGINT or SIGQUIT from outside, by number.
    Signal(i32),
    /// The terminal hung up.
    InputClosed,
}

pub(crate) struct Driver<C: Caller> {
    signals: Signals,
    session: Session,
    readable: Readable,
    input: Input,
    caller: C,
    events: Option<mpsc::Receiver<C::Event>>,
    banner: Option<BannerSpec>,
    facts: Facts,
    conversation: Page,
    viewport: Viewport,
    editor: Editor,
    screen: Screen,
    view: View,
    /// What the last frame was drawn in.
    worn: Option<Look>,
    suspend_owed: bool,
    dirty: bool,
    full_shown: bool,
    leave_until: Option<Instant>,
    tick: Option<(Instant, Duration)>,
}

enum Wake<E> {
    Input(Result<(), TermError>),
    Event(Option<E>),
    Written(Result<Shown, ScreenError>),
    Tick,
    Escape,
    LeaveWindow,
    Resize,
    Suspend,
    Continued,
    Ended,
    Leave(i32),
}

impl<C: Caller> Driver<C> {
    /// Registers the session's signals, then calls `enter` (normally
    /// [`Session::enter`]). `input_cap` is the request bound in bytes (the
    /// host's `prompt_max_bytes`). The signal handlers stay installed for the
    /// rest of the process, so the caller owns exit after `run` returns.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        enter: impl FnOnce() -> Result<Session, TermError>,
        caller: C,
        events: mpsc::Receiver<C::Event>,
        banner: Option<BannerSpec>,
        conversation: Page,
        input_cap: usize,
        facts: Facts,
    ) -> Result<Self, ScreenError> {
        let signals = Signals::register()?;
        let session = enter()?;
        Ok(Self {
            signals,
            readable: Readable::new(session.input())?,
            screen: Screen::open(&session)?,
            session,
            input: Input::new(),
            events: Some(events),
            banner,
            facts,
            conversation,
            viewport: Viewport::new(),
            editor: Editor::new(input_cap),
            view: View::new(caller.look()),
            worn: None,
            suspend_owed: false,
            dirty: true,
            full_shown: false,
            leave_until: None,
            tick: None,
            caller,
        })
    }

    /// Runs until the person leaves or a signal ends it; the terminal is
    /// restored before this returns, and the caller handed back.
    pub(crate) async fn run(mut self) -> (C, Result<Exit, ScreenError>) {
        let result = self.drive().await;
        if self.screen.busy() {
            let _ = tokio::time::timeout(LEAVE_WAIT, self.screen.written(&self.session)).await;
        }
        if self.screen.busy() {
            self.session.restore_termios_only();
        }
        let Driver {
            session,
            readable,
            screen,
            caller,
            signals,
            ..
        } = self;
        drop(screen);
        drop(readable);
        drop(session);
        drop(signals);
        (caller, result)
    }

    async fn drive(&mut self) -> Result<Exit, ScreenError> {
        loop {
            if self.session.is_ended() {
                return Err(TermError::Ended.into());
            }
            if self.dirty {
                self.draw()?;
            }
            self.schedule();
            let escape_at = self.input.pending_since().map(|at| at + ESCAPE_WAIT);
            let wake = tokio::select! {
                waited = self.readable.wait() => Wake::Input(waited),
                shown = self.screen.written(&self.session), if self.screen.busy() => {
                    Wake::Written(shown)
                }
                event = recv(&mut self.events) => Wake::Event(event),
                () = at(self.tick.map(|(at, _)| at)) => Wake::Tick,
                () = at(escape_at) => Wake::Escape,
                () = at(self.leave_until) => Wake::LeaveWindow,
                wake = self.signals.next() => wake,
                () = self.session.ended() => Wake::Ended,
            };
            if let Some(exit) = self.wake(wake)? {
                return Ok(exit);
            }
        }
    }

    fn wake(&mut self, wake: Wake<C::Event>) -> Result<Option<Exit>, ScreenError> {
        match wake {
            Wake::Input(waited) => {
                waited?;
                match self.input.fill(self.session.input())? {
                    Filled::End => Ok(Some(Exit::InputClosed)),
                    Filled::Bytes => self.keys(false),
                }
            }
            Wake::Escape => self.keys(true),
            Wake::Written(shown) => {
                self.shown(shown?)?;
                Ok(None)
            }
            Wake::Event(Some(event)) => {
                let step = self.caller.event(event, &mut self.conversation.store);
                Ok(self.step(step))
            }
            Wake::Event(None) => {
                self.events = None;
                Ok(None)
            }
            Wake::Tick => {
                self.tick = None;
                let step = self.caller.tick(&mut self.conversation.store);
                Ok(self.step(step))
            }
            Wake::LeaveWindow => {
                self.editor.disarm_leave();
                self.leave_until = None;
                Ok(None)
            }
            Wake::Resize => {
                let _ = self.screen.resize(&self.session);
                self.dirty = true;
                Ok(None)
            }
            Wake::Suspend => {
                self.suspend()?;
                Ok(None)
            }
            Wake::Continued => {
                self.session.reenter()?;
                self.screen.reentered(&self.session)?;
                self.dirty = true;
                Ok(None)
            }
            Wake::Ended => Err(TermError::Ended.into()),
            Wake::Leave(signal) => Ok(Some(Exit::Signal(signal))),
        }
    }

    /// Waits for the frame being written, so the modes' reset follows it whole.
    fn suspend(&mut self) -> Result<(), ScreenError> {
        if self.screen.busy() {
            self.suspend_owed = true;
            return Ok(());
        }
        self.suspend_owed = false;
        if self.session.suspend()? {
            self.screen.reentered(&self.session)?;
        } else {
            let _ = self.conversation.store.push_note(NO_SUSPEND);
        }
        self.dirty = true;
        Ok(())
    }

    /// The frame the writer held is done with: what it drew is marked only when
    /// the window shows it as drawn.
    fn shown(&mut self, shown: Shown) -> Result<(), ScreenError> {
        match shown {
            Shown::Whole => {
                self.view.mark(&mut self.conversation);
                self.viewport.shown();
            }
            Shown::Changed => {
                self.viewport.not_shown();
                self.dirty = true;
            }
            Shown::Unknown => self.viewport.not_shown(),
        }
        if self.suspend_owed {
            self.suspend()?;
        }
        Ok(())
    }

    fn step(&mut self, step: Step) -> Option<Exit> {
        match step {
            Step::Unchanged => None,
            Step::Changed => {
                self.dirty = true;
                None
            }
            Step::Leave => Some(Exit::Bye),
        }
    }

    fn schedule(&mut self) {
        self.tick = match (self.caller.pace().period(), self.tick) {
            (None, _) => None,
            (Some(period), Some((at, was))) if period == was => Some((at, was)),
            (Some(period), _) => Some((Instant::now() + period, period)),
        };
    }

    fn keys(&mut self, flush: bool) -> Result<Option<Exit>, ScreenError> {
        let mut exit = None;
        while let Some(key) = self.input.next_key(flush) {
            exit = self.key(key)?;
            if exit.is_some() {
                break;
            }
        }
        self.input.compact();
        Ok(exit)
    }

    fn key(&mut self, key: Key) -> Result<Option<Exit>, ScreenError> {
        if key == Key::Ctrl('z') {
            self.suspend()?;
            return Ok(None);
        }
        if key == Key::Ctrl('r') {
            let on = !self.conversation.formatted();
            self.viewport
                .keep(&mut self.conversation, |page| page.set_formatted(on));
            self.dirty = true;
            return Ok(None);
        }
        if self.viewport.key(&mut self.conversation, &key) {
            self.dirty = true;
            return Ok(None);
        }
        let revision = self.editor.revision();
        let outcome = match key {
            Key::Ctrl('i') => self.complete(),
            _ => self.editor.apply(&key),
        };
        if key == Key::Escape || self.editor.revision() != revision {
            let step = self.caller.dismiss();
            if let Some(exit) = self.step(step) {
                return Ok(Some(exit));
            }
        }
        let full = matches!(outcome, EditOutcome::Full);
        let exit = match outcome {
            EditOutcome::Submitted(text) => {
                self.dirty = true;
                let step = self.caller.submit(text, &mut self.conversation.store);
                self.step(step)
            }
            EditOutcome::Changed | EditOutcome::Cleared => {
                self.dirty = true;
                None
            }
            EditOutcome::Full if !self.full_shown => {
                let notice = format!(
                    "the request is at its limit of {} bytes",
                    self.editor.capacity()
                );
                let _ = self.conversation.store.push_note(&notice);
                self.dirty = true;
                None
            }
            EditOutcome::Full | EditOutcome::Nothing => None,
            EditOutcome::LeaveRequested => {
                let step = self.caller.leave(&mut self.conversation.store);
                self.step(step)
            }
        };
        self.full_shown = full;
        self.leave_until = match (self.editor.leave_armed(), self.leave_until) {
            (false, _) => None,
            (true, Some(until)) => Some(until),
            (true, None) => Some(Instant::now() + LEAVE_WINDOW),
        };
        Ok(exit)
    }

    /// Tab with the cursor at the end: what the caller completes is typed,
    /// one character at a time.
    fn complete(&mut self) -> EditOutcome {
        self.editor.disarm_leave();
        let text = self.editor.text();
        if self.editor.cursor() != text.len() {
            return EditOutcome::Nothing;
        }
        let Some(rest) = self.caller.complete(text) else {
            return EditOutcome::Nothing;
        };
        let mut outcome = EditOutcome::Nothing;
        for c in rest.chars() {
            outcome = self.editor.apply(&Key::Char(c));
            if matches!(outcome, EditOutcome::Full) {
                break;
            }
        }
        outcome
    }

    /// Draws a frame and hands it to the writer; while it holds one, the frame
    /// is drawn once that one is written.
    fn draw(&mut self) -> Result<(), ScreenError> {
        self.conversation.learn(self.caller.names());
        let look = self.caller.look();
        if self.worn != Some(look) {
            self.worn = Some(look);
            self.view.wear(look);
            self.viewport
                .keep(&mut self.conversation, |page| page.set_marks(look.marks()));
            self.screen.wear(look.console_load(self.banner.as_ref()));
        }
        let summary = self.caller.summary();
        let menu = self
            .editor
            .slash_prefix()
            .map(|prefix| self.caller.menu(prefix))
            .unwrap_or_default();
        let aim = self.caller.aim(self.editor.text());
        let listing = self.caller.listing();
        let waiting = self.caller.waiting();
        let scene = Scene {
            banner: self.banner.as_ref(),
            facts: &self.facts,
            summary: &summary,
            page: &mut self.conversation,
            viewport: &mut self.viewport,
            editor: &self.editor,
            menu: &menu,
            aim: &aim,
            listing: listing.as_ref(),
            waiting: &waiting,
        };
        let view = &mut self.view;
        if self.screen.draw(|buf| view.draw(scene, buf))? {
            self.dirty = false;
        }
        Ok(())
    }
}

async fn at(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn recv<E>(events: &mut Option<mpsc::Receiver<E>>) -> Option<E> {
    match events {
        Some(events) => events.recv().await,
        None => std::future::pending().await,
    }
}

fn one(kind: SignalKind) -> Result<tokio::signal::unix::Signal, TermError> {
    signal(kind).map_err(TermError::Signals)
}

/// The signals that end a session: SIGTERM, SIGHUP, SIGINT and SIGQUIT.
pub(crate) struct Ending {
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
}

impl Ending {
    pub(crate) fn register() -> Result<Self, TermError> {
        Ok(Self {
            term: one(SignalKind::terminate())?,
            hup: one(SignalKind::hangup())?,
            int: one(SignalKind::interrupt())?,
            quit: one(SignalKind::quit())?,
        })
    }

    /// The number of the next one to arrive.
    pub(crate) async fn next(&mut self) -> i32 {
        tokio::select! {
            Some(()) = self.term.recv() => Signal::SIGTERM as i32,
            Some(()) = self.hup.recv() => Signal::SIGHUP as i32,
            Some(()) = self.int.recv() => Signal::SIGINT as i32,
            Some(()) = self.quit.recv() => Signal::SIGQUIT as i32,
        }
    }
}

struct Signals {
    winch: tokio::signal::unix::Signal,
    tstp: tokio::signal::unix::Signal,
    cont: tokio::signal::unix::Signal,
    ending: Ending,
}

impl Signals {
    fn register() -> Result<Self, TermError> {
        Ok(Self {
            winch: one(SignalKind::window_change())?,
            tstp: one(SignalKind::from_raw(Signal::SIGTSTP as i32))?,
            cont: one(SignalKind::from_raw(Signal::SIGCONT as i32))?,
            ending: Ending::register()?,
        })
    }

    async fn next<E>(&mut self) -> Wake<E> {
        tokio::select! {
            Some(()) = self.winch.recv() => Wake::Resize,
            Some(()) = self.tstp.recv() => Wake::Suspend,
            Some(()) = self.cont.recv() => Wake::Continued,
            signal = self.ending.next() => Wake::Leave(signal),
        }
    }
}

/// The stdin read buffer: one zeroizing allocation, never grown; an incomplete
/// sequence at its end carries over to the next read.
struct Input {
    buf: Zeroizing<Vec<u8>>,
    decoder: Decoder,
    start: usize,
    filled: usize,
    read_at: Option<Instant>,
}

enum Filled {
    Bytes,
    End,
}

impl Input {
    fn new() -> Self {
        Self {
            buf: Zeroizing::new(vec![0; READ_BYTES]),
            decoder: Decoder::new(),
            start: 0,
            filled: 0,
            read_at: None,
        }
    }

    fn fill(&mut self, fd: &impl AsFd) -> Result<Filled, TermError> {
        self.compact();
        if self.filled == self.buf.len() {
            return Ok(Filled::Bytes);
        }
        match nix::unistd::read(fd.as_fd(), &mut self.buf[self.filled..]) {
            Ok(0) | Err(Errno::EIO) => Ok(Filled::End),
            Ok(n) => {
                self.filled += n;
                self.read_at = Some(Instant::now());
                Ok(Filled::Bytes)
            }
            Err(Errno::EINTR | Errno::EAGAIN) => Ok(Filled::Bytes),
            Err(e) => Err(TermError::Read(e)),
        }
    }

    /// When the bytes left over are an incomplete sequence, the time they arrived.
    fn pending_since(&self) -> Option<Instant> {
        (self.start < self.filled).then_some(self.read_at).flatten()
    }

    fn next_key(&mut self, flush: bool) -> Option<Key> {
        let flush = flush || (self.start == 0 && self.filled == self.buf.len());
        while self.start < self.filled {
            let pending = &self.buf[self.start..self.filled];
            let (key, used) = if flush {
                self.decoder.flush(pending)
            } else {
                self.decoder.next(pending)
            };
            if used == 0 {
                return None;
            }
            self.start += used;
            if key.is_some() {
                return key;
            }
        }
        None
    }

    fn compact(&mut self) {
        let left = self.filled - self.start;
        self.buf.copy_within(self.start..self.filled, 0);
        self.buf[left..self.filled].zeroize();
        self.start = 0;
        self.filled = left;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::screen::rows::push_report;
    use crate::screen::term::{ENTER, LEAVE};
    use crate::screen::testing::{
        modes, one_session, pty, resumed, showing, stopped, stopped_restored_then_continued, Child,
        Model, Pty, Term, CHILD, FRAME_END, JOB, ORPHAN, PROMPTLY, WAIT,
    };
    use crate::screen::tui::theme::Depth;
    use crate::screen::{Aimed, HeaderState, ListRow, Listing, MenuItem, RowMark, Summary};
    use crate::tasking::session::SPIN_MS;
    use crate::tasking::text::{spin, Words};
    use maknae_client::EntryId;
    use maknae_proto::BannerColor;
    use nix::sys::signal::{kill, Signal};
    use nix::sys::termios::{tcgetattr, tcsetattr, SetArg};
    use nix::sys::wait::WaitStatus;
    use nix::unistd::Pid;
    use std::sync::{mpsc as std_mpsc, Arc, Mutex};
    use std::time::Duration;

    const LOOK: Look = Look {
        depth: Depth::True,
        console: false,
        ink: maknae_client::ui::Ink::Fixed(maknae_client::ui::DARK),
    };

    #[derive(Default)]
    struct Seen {
        submitted: Vec<String>,
        ticks: u32,
        leaves: u32,
        dismissed: u32,
        /// The list is open.
        listed: bool,
    }

    struct Fake {
        pace: Pace,
        on_tick: Step,
        seen: Arc<Mutex<Seen>>,
        refused_leaves: u32,
        leave_on_dismiss: bool,
        look: Look,
    }

    impl Fake {
        fn new(pace: Pace, on_tick: Step) -> (Self, Arc<Mutex<Seen>>) {
            let seen = Arc::new(Mutex::new(Seen::default()));
            (
                Self {
                    pace,
                    on_tick,
                    seen: Arc::clone(&seen),
                    refused_leaves: 0,
                    leave_on_dismiss: false,
                    look: LOOK,
                },
                seen,
            )
        }
    }

    impl Commands for Fake {
        fn summary(&self) -> Summary {
            Summary {
                state: HeaderState::Connected,
                agents: None,
                tasks: None,
                held: 0,
                inbox: 0,
                reports_waiting: 0,
                notice_waiting: false,
                stale: false,
                nothing_waiting: false,
            }
        }

        fn menu(&self, _prefix: &str) -> Vec<MenuItem> {
            Vec::new()
        }

        fn aim(&self, _line: &str) -> Aimed {
            Aimed::Agent {
                name: "hobi".into(),
                standing: None,
                sends: true,
            }
        }

        /// While animating, task #1 runs in the open list and its spinner
        /// turns once a tick.
        fn listing(&self) -> Option<Listing> {
            let seen = self.seen.lock().unwrap();
            let running = self.pace == Pace::Animating;
            (seen.listed || running).then(|| Listing {
                title: "Tasks".into(),
                rows: vec![ListRow {
                    mark: Some(RowMark::Running(spin(u64::from(seen.ticks) * SPIN_MS))),
                    text: if running {
                        "#1 working".into()
                    } else {
                        "sentinel-887-list-row".into()
                    },
                }],
                more: "",
            })
        }

        fn look(&self) -> Look {
            self.look
        }

        fn waiting(&self) -> Vec<(String, u32)> {
            Vec::new()
        }

        fn complete(&self, line: &str) -> Option<String> {
            crate::screen::complete(line, ["/help", "/tasks", "/stop", "/status"])
        }

        fn names(&self) -> &[String] {
            &[]
        }
    }

    impl Caller for Fake {
        /// A note to push.
        type Event = &'static str;

        fn pace(&self) -> Pace {
            self.pace
        }

        fn tick(&mut self, _conversation: &mut Conversation) -> Step {
            self.seen.lock().unwrap().ticks += 1;
            self.on_tick
        }

        fn event(&mut self, note: &'static str, conversation: &mut Conversation) -> Step {
            conversation.push_note(note).unwrap();
            Step::Changed
        }

        fn submit(&mut self, text: Zeroizing<String>, _conversation: &mut Conversation) -> Step {
            let mut seen = self.seen.lock().unwrap();
            seen.listed |= text.as_str() == "/tasks";
            seen.submitted.push(text.to_string());
            Step::Changed
        }

        fn dismiss(&mut self) -> Step {
            let mut seen = self.seen.lock().unwrap();
            seen.dismissed += 1;
            if self.leave_on_dismiss {
                Step::Leave
            } else if std::mem::take(&mut seen.listed) {
                Step::Changed
            } else {
                Step::Unchanged
            }
        }

        fn leave(&mut self, _conversation: &mut Conversation) -> Step {
            let mut seen = self.seen.lock().unwrap();
            seen.leaves += 1;
            if seen.leaves > self.refused_leaves {
                Step::Leave
            } else {
                Step::Changed
            }
        }
    }

    type Ran = Result<Exit, String>;

    fn facts() -> Facts {
        Facts {
            directory: String::new(),
            binds: Vec::new(),
        }
    }

    fn empty() -> Page {
        Page::new(Conversation::new(1 << 20, 64 * 1024), Words::new("hobi"))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn driver(
        enter: impl FnOnce() -> Result<Session, TermError>,
        caller: Fake,
        events: mpsc::Receiver<&'static str>,
        banner: Option<BannerSpec>,
        page: Page,
    ) -> Result<Driver<Fake>, ScreenError> {
        Driver::new(enter, caller, events, banner, page, 4096, facts())
    }

    fn run_on(
        enter: impl FnOnce() -> Result<Session, TermError>,
        caller: Fake,
        events: mpsc::Receiver<&'static str>,
        banner: Option<BannerSpec>,
        page: Page,
    ) -> Ran {
        runtime().block_on(async {
            let driver = driver(enter, caller, events, banner, page).map_err(|e| e.to_string())?;
            driver.run().await.1.map_err(|e| e.to_string())
        })
    }

    /// A session on `pty` with `banner` and `page`, and the sender of its events.
    fn drive_with(
        pty: &Pty,
        caller: Fake,
        banner: Option<BannerSpec>,
        page: Page,
    ) -> (mpsc::Sender<&'static str>, std_mpsc::Receiver<Ran>) {
        let (input, output) = (pty.slave(), pty.slave());
        let (events, rx) = mpsc::channel(1);
        let (tx, done) = std_mpsc::channel();
        std::thread::spawn(move || {
            let enter = move || Session::enter_on(input, output);
            let _ = tx.send(run_on(enter, caller, rx, banner, page));
        });
        (events, done)
    }

    fn drive(pty: &Pty, caller: Fake) -> (mpsc::Sender<&'static str>, std_mpsc::Receiver<Ran>) {
        drive_with(pty, caller, None, empty())
    }

    /// The modelled terminal once the first frame is in.
    fn first(pty: &mut Pty) -> Model {
        let mut model = Model::new(24, 80);
        model.frame(pty);
        model
    }

    fn ended(done: &std_mpsc::Receiver<Ran>) -> Ran {
        done.recv_timeout(WAIT)
            .unwrap_or_else(|_| Err("the session did not end within 10 s".into()))
    }

    /// Waits for the writer to be done with the frame `driver` handed it.
    async fn written(driver: &mut Driver<Fake>) -> Shown {
        tokio::time::timeout(WAIT, driver.screen.written(&driver.session))
            .await
            .expect("the writer finished within 10 s")
            .unwrap()
    }

    fn opened(pty: &Pty, page: Page) -> Driver<Fake> {
        let (input, output) = (pty.slave(), pty.slave());
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, rx) = mpsc::channel(1);
        let enter = move || Session::enter_on(input, output);
        driver(enter, caller, rx, None, page).unwrap()
    }

    #[test]
    fn a_report_is_seen_only_when_its_frame_was_written_as_drawn() {
        let _one = one_session();
        let pty = pty(24, 80);
        let mut page = empty();
        let report = push_report(&mut page.store, "the report");
        runtime().block_on(async {
            let mut driver = opened(&pty, page);
            for (shown, seen, owed) in [
                (Shown::Changed, false, true),
                (Shown::Unknown, false, false),
                (Shown::Whole, true, false),
            ] {
                driver.draw().unwrap();
                assert!(!driver.dirty && driver.screen.busy(), "{shown:?}");
                assert_eq!(written(&mut driver).await, Shown::Whole);
                driver.shown(shown).unwrap();
                assert_eq!(
                    driver.conversation.store.is_seen(report),
                    Some(seen),
                    "{shown:?}"
                );
                assert_eq!(driver.dirty, owed, "{shown:?}");
            }
        });
    }

    /// The row under the header's rule.
    fn region_top(term: &Term) -> String {
        let rows = term.rows();
        let rule = rows
            .iter()
            .position(|r| r.starts_with('─'))
            .expect("a rule");
        rows[rule + 1].clone()
    }

    #[test]
    fn a_hold_let_go_of_by_a_frame_not_shown_is_taken_again() {
        use crate::screen::viewport::Scroll;
        let _one = one_session();
        let mut pty = pty(24, 80);
        let mut page = empty();
        let text: Vec<String> = (0..60).map(|i| format!("line {i}")).collect();
        let report = push_report(&mut page.store, &text.join("\n"));
        runtime().block_on(async {
            let mut driver = opened(&pty, page);
            let mut model = Model::new(24, 80);
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::Top);
            for _ in 0..10 {
                driver.draw().unwrap();
                if driver.viewport.following() {
                    break;
                }
                assert_eq!(written(&mut driver).await, Shown::Whole);
                driver.shown(Shown::Whole).unwrap();
                model.frame(&mut pty);
                driver
                    .viewport
                    .scroll(&mut driver.conversation, Scroll::PageDown);
            }
            assert!(driver.viewport.following(), "the last page let go");
            pty.set_size(12, 80);
            let shown = written(&mut driver).await;
            assert_eq!(shown, Shown::Changed);
            driver.shown(shown).unwrap();
            model.frame(&mut pty);
            let began = region_top(&model.term);
            assert!(!driver.viewport.following(), "the hold was not taken again");
            driver.screen.resize(&driver.session).unwrap();
            model.term.resize(12, 80);
            driver.draw().unwrap();
            assert_eq!(written(&mut driver).await, Shown::Whole);
            driver.shown(Shown::Whole).unwrap();
            model.frame(&mut pty);
            assert_eq!(region_top(&model.term), began, "held where the page began");
            for _ in 0..10 {
                if driver.viewport.following() {
                    break;
                }
                driver
                    .viewport
                    .scroll(&mut driver.conversation, Scroll::PageDown);
                driver.draw().unwrap();
                assert_eq!(written(&mut driver).await, Shown::Whole);
                driver.shown(Shown::Whole).unwrap();
            }
            assert_eq!(driver.conversation.store.is_seen(report), Some(true));
        });
    }

    #[test]
    fn a_window_that_reports_no_size_for_a_moment_does_not_end_the_session() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        pty.set_size(0, 0);
        kill(Pid::this(), Signal::SIGWINCH).unwrap();
        assert!(pty.out.wait_for(FRAME_END), "no frame after the resize");
        let quiet = pty.out.arriving_within(Duration::from_millis(500));
        events.blocking_send("sentinel-887-no-size").unwrap();
        assert!(pty.out.wait_for(FRAME_END), "the event drew nothing");
        let still = pty.out.arriving_within(Duration::from_millis(500));
        pty.set_size(24, 80);
        kill(Pid::this(), Signal::SIGWINCH).unwrap();
        assert!(pty.out.wait_for(FRAME_END), "no frame at the size back");
        model.catch_up(&pty);
        assert!(showing("sentinel-887-no-size")(&model.term));
        assert_eq!((quiet, still), (0, 0), "frames were drawn in a loop");
        pty.type_keys(b"\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn a_size_changed_with_no_signal_is_taken_at_the_next_write_and_the_session_settles() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        pty.set_size(30, 100);
        model.term.resize(30, 100);
        events.blocking_send("sentinel-887-unsignalled").unwrap();
        assert!(
            model.until(&mut pty, |t| {
                t.row(29).contains("Enter send") && showing("sentinel-887-unsignalled")(t)
            }),
            "the screen never fit the new size"
        );
        let quiet = pty.out.arriving_within(Duration::from_millis(500));
        assert_eq!(quiet, 0, "frames were drawn in a loop");
        pty.type_keys(b"\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    /// Notes enough to put the report below row 12 of a 24-row window.
    fn below_the_fold() -> (Page, EntryId) {
        let mut page = empty();
        for i in 0..30 {
            page.store.push_note(&format!("note {i}")).unwrap();
        }
        let report = push_report(&mut page.store, "sentinel-887-regrown");
        (page, report)
    }

    #[test]
    fn a_window_shrunk_and_grown_back_unsignalled_marks_nothing_until_a_whole_frame_wrote_it() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (page, report) = below_the_fold();
        runtime().block_on(async {
            let mut driver = opened(&pty, page);
            let mut model = Model::new(24, 80);
            for rows in [12, 24] {
                driver.draw().unwrap();
                pty.set_size(rows, 80);
                let shown = written(&mut driver).await;
                assert_eq!(shown, Shown::Changed, "{rows}");
                driver.shown(shown).unwrap();
                assert_eq!(driver.conversation.store.is_seen(report), Some(false));
                model.frame(&mut pty);
                model.term.resize(usize::from(rows), 80);
            }
            driver.draw().unwrap();
            assert_eq!(written(&mut driver).await, Shown::Whole);
            driver.shown(Shown::Whole).unwrap();
            model.frame(&mut pty);
            assert!(showing("sentinel-887-regrown")(&model.term));
            assert!(model.term.row(23).contains("Enter send"));
            assert_eq!(driver.conversation.store.is_seen(report), Some(true));
        });
    }

    #[test]
    fn a_window_whose_size_could_not_be_read_marks_nothing_until_a_whole_frame_wrote_it() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (page, report) = below_the_fold();
        runtime().block_on(async {
            let mut driver = opened(&pty, page);
            let mut model = Model::new(24, 80);
            driver.draw().unwrap();
            pty.set_size(0, 0);
            let shown = written(&mut driver).await;
            assert_eq!(shown, Shown::Unknown);
            driver.shown(shown).unwrap();
            assert!(!driver.dirty, "an unknown size draws again");
            assert_eq!(driver.conversation.store.is_seen(report), Some(false));
            model.frame(&mut pty);
            model.term = Term::new(24, 80);
            pty.set_size(24, 80);
            driver.draw().unwrap();
            assert_eq!(written(&mut driver).await, Shown::Whole);
            driver.shown(Shown::Whole).unwrap();
            model.frame(&mut pty);
            assert!(showing("sentinel-887-regrown")(&model.term));
            assert_eq!(driver.conversation.store.is_seen(report), Some(true));
        });
    }

    #[test]
    fn hostile_report_text_reaches_the_terminal_escaped() {
        let _one = one_session();
        let forged =
            "\u{1b}[1;1H\u{1b}[2J\u{202e}UNCLASSIFIED//TEST\u{1b}[0m\u{9b}31m\n\u{2028}x\u{1b}[?25l";
        let drawn = |text: &str| {
            let mut pty = pty(24, 80);
            let mut page = empty();
            push_report(&mut page.store, text);
            let banner = BannerSpec {
                text: "UNCLASSIFIED//TEST".into(),
                color: Some(BannerColor::Green),
            };
            let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
            let (_events, done) = drive_with(&pty, caller, Some(banner), page);
            let model = first(&mut pty);
            pty.type_keys(b"\x04");
            assert_eq!(ended(&done), Ok(Exit::Bye));
            model.term
        };
        let clean = drawn("a report");
        let hostile = drawn(forged);
        for r in [0, 23] {
            assert_eq!(hostile.cells[r], clean.cells[r], "row {r}");
            assert_eq!(hostile.styles[r], clean.styles[r], "row {r}");
        }
        assert_eq!(hostile.row(0).trim(), "UNCLASSIFIED//TEST");
        let prompt = hostile.rows().iter().position(|r| r.contains('❯'));
        assert!(hostile.cursor_shown);
        assert_eq!(
            Some(hostile.cursor.0),
            prompt,
            "the cursor left the input box"
        );
        assert_eq!(hostile.cursor, clean.cursor);
        assert!(showing(
            "\\u{001b}[1;1H\\u{001b}[2J\\u{202e}UNCLASSIFIED//TEST"
        )(&hostile));
        assert!(showing("\\u{2028}x\\u{001b}[?25l")(&hostile));
    }

    /// The style of the first cell that starts `text`, on the first row holding it.
    fn style_of(term: &Term, text: &str) -> Option<String> {
        let chars: Vec<String> = text.chars().map(String::from).collect();
        term.cells.iter().enumerate().find_map(|(r, row)| {
            (0..row.len().saturating_sub(chars.len() - 1))
                .find(|&c| row[c..c + chars.len()] == chars[..])
                .map(|c| term.styles[r][c].clone())
        })
    }

    fn bold(style: &str) -> bool {
        style.starts_with("1;") || style.starts_with("1m")
    }

    /// Draws a frame, waits for it, and takes it as shown whole.
    async fn whole(driver: &mut Driver<Fake>, model: &mut Model, pty: &mut Pty) {
        driver.draw().unwrap();
        assert_eq!(written(driver).await, Shown::Whole);
        driver.shown(Shown::Whole).unwrap();
        model.frame(pty);
    }

    #[test]
    fn ctrl_r_switches_reports_between_formatted_and_as_sent() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let mut page = empty();
        page.set_formatted(true);
        push_report(&mut page.store, "**sentinel888** plain");
        let (caller, seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive_with(&pty, caller, None, page);
        let mut model = first(&mut pty);
        let formatted = |t: &Term| {
            !showing("**sentinel888**")(t) && style_of(t, "sentinel888").is_some_and(|s| bold(&s))
        };
        assert!(formatted(&model.term), "{:?}", model.term.rows());
        pty.type_keys(b"typed");
        assert!(model.until(&mut pty, showing("❯ typed")));
        pty.type_keys(b"\x12");
        assert!(
            model.until(&mut pty, |t| {
                showing("**sentinel888** plain")(t)
                    && style_of(t, "sentinel888").is_some_and(|s| !bold(&s))
            }),
            "{:?}",
            model.term.rows()
        );
        assert!(showing("❯ typed")(&model.term));
        pty.type_keys(b"\x12");
        assert!(model.until(&mut pty, formatted), "{:?}", model.term.rows());
        pty.type_keys(b"\r\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
        assert_eq!(seen.lock().unwrap().submitted, ["typed"]);
    }

    #[test]
    fn switching_the_view_acknowledges_nothing() {
        use crate::screen::viewport::Scroll;
        let _one = one_session();
        let mut pty = pty(24, 80);
        let mut page = empty();
        page.set_formatted(true);
        let words: Vec<String> = (0..600)
            .map(|i| match i % 5 {
                4 => format!("**w{i}**"),
                _ => format!("w{i}"),
            })
            .collect();
        let report = push_report(&mut page.store, &words.join(" "));
        let first = |term: &Term| {
            let top = region_top(term);
            let word = top.split(' ').find(|w| w.starts_with('w'));
            word.expect("a word on the top row").to_string()
        };
        runtime().block_on(async {
            let mut driver = opened(&pty, page);
            let mut model = Model::new(24, 80);
            let unseen =
                |driver: &Driver<Fake>| driver.conversation.store.is_seen(report) == Some(false);
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::Top);
            whole(&mut driver, &mut model, &mut pty).await;
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::PageDown);
            whole(&mut driver, &mut model, &mut pty).await;
            let word = first(&model.term);
            assert_eq!(driver.key(Key::Ctrl('r')).unwrap(), None);
            assert!(driver.dirty);
            whole(&mut driver, &mut model, &mut pty).await;
            let top = region_top(&model.term);
            let words: Vec<&str> = top.split(' ').map(|w| w.trim_matches('*')).collect();
            assert!(words.contains(&word.as_str()), "{word} in {top:?}");
            while !driver.viewport.following() {
                driver
                    .viewport
                    .scroll(&mut driver.conversation, Scroll::PageDown);
                whole(&mut driver, &mut model, &mut pty).await;
            }
            assert!(showing("**w599**")(&model.term));
            assert!(
                unseen(&driver),
                "rows drawn in two views were counted as one"
            );
            for _ in 0..4 {
                driver.key(Key::Ctrl('r')).unwrap();
                whole(&mut driver, &mut model, &mut pty).await;
                assert!(unseen(&driver), "a switch acknowledged the report");
            }
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::Top);
            whole(&mut driver, &mut model, &mut pty).await;
            while !driver.viewport.following() {
                assert!(unseen(&driver));
                driver
                    .viewport
                    .scroll(&mut driver.conversation, Scroll::PageDown);
                whole(&mut driver, &mut model, &mut pty).await;
            }
            assert_eq!(driver.conversation.store.is_seen(report), Some(true));
        });
    }

    #[test]
    fn a_palette_without_a_surface_shows_the_code_marks() {
        use crate::screen::viewport::Scroll;
        use maknae_client::ui::Ink;
        let _one = one_session();
        let mut pty = pty(24, 80);
        let mut page = empty();
        page.set_formatted(true);
        let spans: Vec<String> = (0..300).map(|i| format!("`x{i}`")).collect();
        push_report(&mut page.store, &format!("**bold888** {}", spans.join(" ")));
        for i in 0..20 {
            page.store.push_note(&format!("note {i}")).unwrap();
        }
        runtime().block_on(async {
            let mut driver = opened(&pty, page);
            driver.caller.look = Look {
                ink: Ink::Plain,
                ..LOOK
            };
            let mut model = Model::new(24, 80);
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::Top);
            whole(&mut driver, &mut model, &mut pty).await;
            let body = style_of(&model.term, "bold888").expect("the report is shown");
            assert!(
                !bold(&body) && showing("**bold888** `x0`")(&model.term),
                "{body:?}"
            );
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::Down(12));
            whole(&mut driver, &mut model, &mut pty).await;
            let spans = |top: &str| -> Vec<String> {
                top.split(|c: char| !c.is_ascii_alphanumeric())
                    .filter(|w| w.starts_with('x'))
                    .map(String::from)
                    .collect()
            };
            let top = region_top(&model.term);
            assert!(top.contains('`'), "{top:?}");
            let word = spans(&top)[0].clone();
            driver.caller.look = LOOK;
            whole(&mut driver, &mut model, &mut pty).await;
            let top = region_top(&model.term);
            assert!(!top.contains('`'), "{top:?}");
            assert!(spans(&top).contains(&word), "{word} in {top:?}");
            driver.caller.look = Look {
                ink: Ink::System,
                ..LOOK
            };
            whole(&mut driver, &mut model, &mut pty).await;
            let top = region_top(&model.term);
            assert!(top.contains('`'), "{top:?}");
            assert!(spans(&top).contains(&word), "{word} in {top:?}");
            driver
                .viewport
                .scroll(&mut driver.conversation, Scroll::Top);
            whole(&mut driver, &mut model, &mut pty).await;
            let body = style_of(&model.term, "bold888").expect("the report is shown");
            assert!(
                bold(&body) && showing("bold888 `x0`")(&model.term),
                "{body:?}"
            );
        });
    }

    #[test]
    fn cr_is_enter_and_lf_is_ctrl_j_through_the_real_line_discipline() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        pty.type_keys(b"a\r");
        pty.type_keys(b"b\nc\r");
        pty.type_keys(b"\x13d");
        let shown = model.until(&mut pty, showing("❯ d"));
        if !shown {
            pty.type_keys(b"\x11");
        }
        assert!(shown, "Ctrl-S froze the output");
        pty.type_keys(b"\r\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
        assert_eq!(seen.lock().unwrap().submitted, ["a", "b\nc", "d"]);
    }

    #[test]
    fn tab_adds_what_the_caller_completes_at_the_end_of_the_input_and_a_pasted_tab_is_text() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        pty.type_keys(b"/he\t");
        assert!(model.until(&mut pty, showing("❯ /help")), "no completion");
        pty.type_keys(b"\x15/he\x01\tX");
        assert!(
            model.until(&mut pty, showing("❯ X/he")),
            "a Tab inside the line added something"
        );
        assert!(seen.lock().unwrap().submitted.is_empty(), "a Tab sent");
        pty.type_keys(b"\x05\x15/help x");
        assert!(model.until(&mut pty, showing("❯ /help x")));
        pty.type_keys(b"\x1b[200~\t\x1b[201~\t\r");
        pty.type_keys(b"/s\t");
        assert!(model.until(&mut pty, showing("❯ /st")), "no shared part");
        pty.type_keys(b"a\t\t");
        assert!(model.until(&mut pty, showing("❯ /status ")), "no command");
        assert_eq!(seen.lock().unwrap().submitted, ["/help x\t"]);
        pty.type_keys(b"y\r\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
        assert_eq!(seen.lock().unwrap().submitted, ["/help x\t", "/status y"]);
    }

    #[test]
    fn escape_and_an_edit_dismiss_the_list_and_a_scroll_key_does_not() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        let listed = showing("sentinel-887-list-row");
        let closed = |t: &Term| !showing("sentinel-887-list-row")(t);
        pty.type_keys(b"/tasks\r");
        assert!(model.until(&mut pty, &listed), "no list");
        let dismissed = seen.lock().unwrap().dismissed;
        pty.type_keys(b"\x1b[5~\x1b[6~\x1b[D");
        assert!(model.until(&mut pty, &listed));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            seen.lock().unwrap().dismissed,
            dismissed,
            "a scroll key dismissed"
        );
        pty.type_keys(b"\x1b");
        assert!(model.until(&mut pty, closed), "Esc left the list open");
        pty.type_keys(b"/tasks\r");
        assert!(model.until(&mut pty, &listed), "no list again");
        pty.type_keys(b"a");
        assert!(model.until(&mut pty, closed), "an edit left the list open");
        pty.type_keys(b"\x03\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn escape_disarms_an_armed_leave() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        pty.type_keys(b"\x03\x1b");
        std::thread::sleep(Duration::from_millis(300));
        pty.type_keys(b"\x03");
        assert!(
            done.recv_timeout(Duration::from_millis(500)).is_err(),
            "a Ctrl-C after Esc left"
        );
        pty.type_keys(b"\x03");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn a_dismiss_that_asks_to_leave_ends_the_session() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (mut caller, seen) = Fake::new(Pace::Idle, Step::Unchanged);
        caller.leave_on_dismiss = true;
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        pty.type_keys(b"a");
        assert_eq!(ended(&done), Ok(Exit::Bye));
        assert_eq!(seen.lock().unwrap().dismissed, 1);
    }

    #[test]
    fn ctrl_d_and_a_second_ctrl_c_ask_the_caller_before_leaving() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (mut caller, seen) = Fake::new(Pace::Idle, Step::Unchanged);
        caller.refused_leaves = 1;
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        pty.type_keys(b"\x04");
        assert!(
            done.recv_timeout(Duration::from_millis(500)).is_err(),
            "a refused leave ended the session"
        );
        assert_eq!(seen.lock().unwrap().leaves, 1);
        pty.type_keys(b"\x03\x03");
        assert_eq!(ended(&done), Ok(Exit::Bye));
        assert_eq!(seen.lock().unwrap().leaves, 2);
    }

    #[test]
    fn sigwinch_produces_a_resize_and_a_redraw_at_the_new_size() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        assert!(model.term.row(23).contains("Enter send"));
        pty.set_size(30, 100);
        model.term.resize(30, 100);
        kill(Pid::this(), Signal::SIGWINCH).unwrap();
        assert!(
            model.until(&mut pty, |t| t.row(29).contains("Enter send")),
            "no bottom row on row 30 after the resize"
        );
        assert!(!model.term.row(23).contains("Enter send"));
        pty.type_keys(b"\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn nothing_is_written_when_nothing_changed() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        assert_eq!(pty.out.arriving_within(Duration::from_secs(2)), 0);
        pty.type_keys(b"\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn a_tick_that_changes_nothing_writes_nothing() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, seen) = Fake::new(Pace::Open, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        assert_eq!(pty.out.arriving_within(Duration::from_millis(2500)), 0);
        assert!(seen.lock().unwrap().ticks >= 1, "the clock never ticked");
        pty.type_keys(b"\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn an_animating_status_line_is_redrawn_on_the_spinner_tick() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, seen) = Fake::new(Pace::Animating, Step::Changed);
        let (_events, done) = drive(&pty, caller);
        let mut model = first(&mut pty);
        let task_line = |t: &Term| t.rows().into_iter().find(|r| r.contains("#1 working"));
        let mut was = task_line(&model.term);
        assert!(was.is_some(), "no task line");
        for turn in 0..4 {
            assert!(
                model.until(&mut pty, |t| task_line(t) != was),
                "the spinner did not turn ({turn})"
            );
            was = task_line(&model.term);
        }
        assert!(seen.lock().unwrap().ticks >= 4);
        pty.type_keys(b"\x04");
        assert_eq!(ended(&done), Ok(Exit::Bye));
    }

    #[test]
    fn sighup_leaves_and_restores_the_terminal() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        kill(Pid::this(), Signal::SIGHUP).unwrap();
        assert_eq!(ended(&done), Ok(Exit::Signal(Signal::SIGHUP as i32)));
        assert!(pty.out.wait_for(LEAVE));
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn sigterm_sigint_and_sigquit_leave_and_restore_the_terminal() {
        let _one = one_session();
        for sig in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGQUIT] {
            let mut pty = pty(24, 80);
            let before = modes(&pty.slave);
            let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
            let (_events, done) = drive(&pty, caller);
            assert!(pty.out.wait_for(FRAME_END), "no first frame before {sig:?}");
            kill(Pid::this(), sig).unwrap();
            assert_eq!(ended(&done), Ok(Exit::Signal(sig as i32)), "{sig:?}");
            assert!(pty.out.wait_for(LEAVE), "{sig:?} left the modes on");
            assert_eq!(modes(&pty.slave), before, "{sig:?} left the terminal raw");
        }
    }

    #[test]
    fn a_signal_ends_the_session_and_restores_termios_while_output_is_stopped() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let (caller, _seen) = Fake::new(Pace::Animating, Step::Changed);
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        stopped(&pty);
        kill(Pid::this(), Signal::SIGTERM).unwrap();
        let ran = done.recv_timeout(PROMPTLY);
        let after = modes(&pty.slave);
        resumed(&pty);
        assert_eq!(
            ran.ok(),
            Some(Ok(Exit::Signal(Signal::SIGTERM as i32))),
            "the session did not end within 3 s of SIGTERM"
        );
        assert_eq!(after, before, "the terminal was left raw");
    }

    #[test]
    fn a_hung_up_terminal_ends_the_session_as_input_closed() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        assert!(pty.out.wait_for(FRAME_END), "no first frame");
        drop(pty.hang_up());
        assert_eq!(ended(&done), Ok(Exit::InputClosed));
    }

    #[test]
    fn a_panic_on_another_thread_ends_the_session_with_the_terminal_restored() {
        let _one = one_session();
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let original = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, done) = drive(&pty, caller);
        let first = pty.out.wait_for(FRAME_END);
        let _ = std::thread::spawn(|| panic!("a network task")).join();
        let result = ended(&done);
        std::panic::set_hook(original);
        assert!(first, "no first frame");
        assert_eq!(result, Err(TermError::Ended.to_string()));
        assert!(
            pty.out.wait_for(LEAVE),
            "the hook did not end synchronized output and leave the modes"
        );
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn the_read_buffer_never_moves_or_grows() {
        let (r, w) = nix::unistd::pipe().unwrap();
        let mut input = Input::new();
        let (ptr, cap) = (input.buf.as_ptr(), input.buf.capacity());
        let mut paste = b"\x1b[200~".to_vec();
        paste.extend(std::iter::repeat_n(b'x', 3 * READ_BYTES));
        paste.extend_from_slice(b"\x1b[201~");
        let writer = std::thread::spawn(move || {
            crate::screen::term::write_all(&w, &paste).unwrap();
        });
        let deadline = std::time::Instant::now() + WAIT;
        let mut chars = 0;
        while chars < 3 * READ_BYTES {
            assert!(
                std::time::Instant::now() < deadline,
                "the paste was not read within 10 s"
            );
            assert!(matches!(input.fill(&r).unwrap(), Filled::Bytes));
            while let Some(key) = input.next_key(false) {
                if key == Key::Char('x') {
                    chars += 1;
                }
            }
            assert_eq!((input.buf.as_ptr(), input.buf.capacity()), (ptr, cap));
        }
        writer.join().unwrap();
    }

    const SCREEN_CHILD: &str = "screen::run::tests::screen_child";

    #[test]
    #[ignore = "the child process of the stop and continue tests"]
    fn screen_child() {
        let Some(mode) = std::env::var_os(CHILD) else {
            return;
        };
        if mode == ORPHAN {
            nix::unistd::setsid().unwrap();
        }
        let (caller, _seen) = Fake::new(Pace::Idle, Step::Unchanged);
        let (_events, rx) = mpsc::channel(1);
        assert_eq!(
            run_on(Session::enter, caller, rx, None, empty()),
            Ok(Exit::Bye)
        );
    }

    #[test]
    fn ctrl_z_restores_the_terminal_and_stops_and_sigcont_redraws() {
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, SCREEN_CHILD, JOB);
        assert_ne!(modes(&pty.slave), before);
        pty.type_keys(b"\x1a");
        stopped_restored_then_continued(&mut pty, &child, &before);
        child.leave(&pty);
        assert!(pty.out.wait_for(LEAVE));
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn an_outside_sigtstp_stops_like_ctrl_z_and_sigcont_redraws() {
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, SCREEN_CHILD, JOB);
        kill(child.pid, Signal::SIGTSTP).unwrap();
        stopped_restored_then_continued(&mut pty, &child, &before);
        child.leave(&pty);
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn an_outside_sigstop_then_sigcont_reenters_raw_mode_and_redraws() {
        let mut pty = pty(24, 80);
        let cooked = tcgetattr(&pty.slave).unwrap();
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, SCREEN_CHILD, JOB);
        kill(child.pid, Signal::SIGSTOP).unwrap();
        assert_eq!(
            child.status(WAIT),
            Some(WaitStatus::Stopped(child.pid, Signal::SIGSTOP))
        );
        tcsetattr(&pty.slave, SetArg::TCSANOW, &cooked).unwrap();
        assert_eq!(modes(&pty.slave), before);
        kill(child.pid, Signal::SIGCONT).unwrap();
        assert!(pty.out.wait_for(ENTER), "the modes were not entered again");
        assert!(pty.out.wait_for(FRAME_END), "no redraw after SIGCONT");
        assert_ne!(
            modes(&pty.slave),
            before,
            "SIGCONT left the terminal cooked"
        );
        child.leave(&pty);
        assert_eq!(modes(&pty.slave), before);
    }

    #[test]
    fn ctrl_z_in_an_orphaned_group_does_not_stop_the_session() {
        let mut pty = pty(24, 80);
        let before = modes(&pty.slave);
        let child = Child::spawn(&mut pty, SCREEN_CHILD, ORPHAN);
        let mut model = Model::new(24, 80);
        model.fed = pty
            .out
            .seen
            .windows(ENTER.len())
            .position(|w| w == ENTER)
            .unwrap();
        pty.type_keys(b"\x1a");
        assert!(
            model.until(&mut pty, showing("Ctrl-Z is not available")),
            "no notice that Ctrl-Z cannot stop the session"
        );
        assert_eq!(
            child.status(Duration::from_secs(1)),
            None,
            "the session stopped"
        );
        assert_ne!(modes(&pty.slave), before);
        child.leave(&pty);
        assert_eq!(modes(&pty.slave), before);
    }
}
