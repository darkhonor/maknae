//! The full-screen session over every agent (#887): a `maknae_client::Desk`
//! driven by `screen::run` against the kernel, one verb in flight at a time.
use crate::agent_session::{ms, Ask, End, Enter, Event, Hints, Kernel, Left, Tasker, TokenSupply};
use crate::screen::rows::Page;
use crate::screen::run::{Caller, Driver, Exit, Pace, Step};
use crate::screen::tui::screen::ScreenError;
use crate::screen::tui::theme::{Env, Look};
use crate::screen::tui::view::Facts;
use crate::screen::{Aimed, Commands, Listing, MenuItem, Summary};
use crate::stderr::errln;
use crate::tasking::desk;
use crate::tasking::text::{self, Words};
use maknae_agent::hints::{choose, ChooseBound};
use maknae_client::ui::{compile, Palette, UiSettings};
use maknae_client::{Call, Conversation, Desk, Failure, Untrusted, Went, Who};
use maknae_config::{AgentId, ConfigError};
use maknae_loop::tasker::AgentRoster;
use maknae_proto::BindingRequest;
use std::path::Path;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

const UNNAMED: &str = "the kernel takes no agent of this name";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum List {
    Tasks,
    Agents,
    Themes,
}

/// The screen's caller: the desk, where its calls go, and which list is open.
pub(crate) struct Screen {
    desk: Desk,
    asks: mpsc::UnboundedSender<Ask>,
    /// Each name of the desk's, parsed once, by `Who`.
    agents: Vec<Option<AgentId>>,
    start: Instant,
    list: Option<List>,
    env: Env,
    palette: Palette,
}

impl Screen {
    fn new(
        desk: Desk,
        asks: mpsc::UnboundedSender<Ask>,
        start: Instant,
        env: Env,
        palette: Palette,
    ) -> Screen {
        Screen {
            desk,
            asks,
            agents: Vec::new(),
            start,
            list: None,
            env,
            palette,
        }
    }

    /// Sends the desk's next call, if one is due; a call that cannot be sent is
    /// answered as a failure, so the desk never waits on it. True then.
    fn pump(&mut self, now: u64, conv: &mut Conversation) -> bool {
        let Some(call) = self.desk.next_op(now, conv) else {
            return false;
        };
        let ask = match call {
            Call::Agent(who, op) => match self.agent(who) {
                Some(agent) => Ask::Agent(agent, op),
                None => {
                    let why = Untrusted::new(Zeroizing::new(UNNAMED.into()));
                    self.desk.done(Err(Failure::NotSent(why)), now, conv);
                    return true;
                }
            },
            Call::StopAll => Ask::StopAll,
            Call::Agents => Ask::Agents,
        };
        if self.asks.send(ask).is_ok() {
            return false;
        }
        let gone = Failure::Unreachable { maybe_sent: false };
        self.desk.done(Err(gone), now, conv);
        true
    }

    fn agent(&mut self, who: Who) -> Option<AgentId> {
        let known = self.agents.len();
        let names = &self.desk.names()[known..];
        self.agents
            .extend(names.iter().map(|name| AgentId::parse(name).ok()));
        self.agents.get(usize::from(who.0)).cloned().flatten()
    }

    fn opened(&mut self, went: Went) -> Step {
        match went {
            Went::Leave => return Step::Leave,
            Went::Stay => {}
            Went::Tasks => self.list = Some(List::Tasks),
            Went::Agents => self.list = Some(List::Agents),
            Went::Themes => self.list = Some(List::Themes),
            Went::Theme(name) => {
                let settings = UiSettings {
                    theme: Some(name.into()),
                    no_colour: self.env.no_colour,
                };
                self.palette = compile(&settings).palette().clone();
            }
        }
        Step::Changed
    }
}

impl Commands for Screen {
    fn summary(&self) -> Summary {
        desk::summary(&self.desk)
    }
    fn menu(&self, prefix: &str) -> Vec<MenuItem> {
        text::menu(prefix)
    }
    fn aim(&self, line: &str) -> Aimed {
        desk::aimed(&self.desk, line)
    }
    fn listing(&self) -> Option<Listing> {
        match self.list? {
            List::Tasks => Some(desk::task_listing(&self.desk, ms(self.start))),
            List::Agents => Some(desk::agent_listing(&self.desk)),
            List::Themes => Some(desk::theme_listing(&self.palette.name)),
        }
    }
    fn look(&self) -> Look {
        self.env.look(self.palette.ink)
    }
    fn waiting(&self) -> Vec<(String, u32)> {
        desk::waiting(&self.desk)
    }
    fn complete(&self, line: &str) -> Option<String> {
        if line.starts_with('@') {
            return self.desk.complete(line);
        }
        let names = text::menu(line);
        crate::screen::complete(line, names.iter().map(|item| item.name.as_str()))
    }
    fn names(&self) -> &[String] {
        self.desk.names()
    }
}

impl Caller for Screen {
    type Event = Event;

    fn pace(&self) -> Pace {
        if self.desk.stopped() {
            Pace::Idle
        } else if self.desk.animating() {
            Pace::Animating
        } else {
            Pace::Open
        }
    }

    fn tick(&mut self, conversation: &mut Conversation) -> Step {
        let now = ms(self.start);
        let ticked = self.desk.tick(now, conversation);
        let answered = self.pump(now, conversation);
        let spinning = self.list == Some(List::Tasks) && self.desk.animating();
        if ticked || answered || spinning {
            Step::Changed
        } else {
            Step::Unchanged
        }
    }

    fn event(&mut self, event: Event, conversation: &mut Conversation) -> Step {
        let now = ms(self.start);
        match event {
            Event::Done(answer, unseen) => {
                self.desk.done(answer, now, conversation);
                if let Some(unseen) = unseen {
                    self.desk.unseen(unseen, conversation);
                }
            }
            Event::LoginExpired => self.desk.signed_out(conversation),
        }
        self.pump(now, conversation);
        Step::Changed
    }

    fn submit(&mut self, text: Zeroizing<String>, conversation: &mut Conversation) -> Step {
        let now = ms(self.start);
        let went = self.desk.enter(text, now, conversation);
        self.pump(now, conversation);
        self.opened(went)
    }

    fn leave(&mut self, conversation: &mut Conversation) -> Step {
        let went = self.desk.leave(conversation);
        self.opened(went)
    }

    fn dismiss(&mut self) -> Step {
        match self.list.take() {
            Some(_) => Step::Changed,
            None => Step::Unchanged,
        }
    }
}

/// Runs the session over every agent `roster` lists, addressed to `address`
/// when it is listed, until the person leaves or a signal ends it.
pub(crate) async fn full_screen<T: Tasker, S: TokenSupply>(
    kernel: &Kernel<T, S>,
    roster: AgentRoster,
    address: Option<&str>,
    input_cap: usize,
    facts: Facts,
    enter: Enter,
    skin: Skin,
) -> (End, Left) {
    let (ask_tx, ask_rx) = mpsc::unbounded_channel();
    let (event_tx, event_rx) = mpsc::channel(4);
    let start = Instant::now();
    let mut conversation = Conversation::for_prompt_ceiling(maknae_config::PROMPT_MAX_CEILING);
    let (entries, undecided) = desk::roster(roster.entries, roster.undecided);
    if let Some(note) = skin.note {
        // Only a note larger than a whole conversation finds no room.
        let _ = conversation.push_note(&note);
    }
    let desk = Desk::new(&entries, undecided, address);
    if let (Some(name), None) = (address, desk.addressed()) {
        errln!("{}", text::past_the_list(name));
        return (End::Failed, Left::default());
    }
    let mut screen = Screen::new(desk, ask_tx, start, skin.env, skin.palette);
    screen.pump(0, &mut conversation);
    let page = page(conversation, screen.desk.names());
    let driver = match Driver::new(
        enter,
        screen,
        event_rx,
        roster.banner,
        page,
        input_cap,
        facts,
    ) {
        Ok(driver) => driver,
        Err(e) => {
            errln!("maknae: {e}");
            return (End::Failed, Left::default());
        }
    };
    let run = driver.run();
    tokio::pin!(run);
    let (screen, result) = tokio::select! {
        out = &mut run => out,
        () = kernel.serve_asks(ask_rx, event_tx) => run.await,
    };
    let end = screen_end(result, screen.desk.stopped());
    let left = Left::of_desk(&screen.desk);
    drop(screen);
    (left.end(end), left)
}

/// The session's conversation as rows, reports formatted.
fn page(conversation: Conversation, names: &[String]) -> Page {
    let mut page = Page::new(conversation, Words::desk(names));
    page.set_formatted(true);
    page
}

pub(crate) fn screen_end(result: Result<Exit, ScreenError>, stopped: bool) -> End {
    match result {
        Ok(Exit::Signal(signal)) => End::Signal(signal),
        Ok(Exit::Bye | Exit::InputClosed) if stopped => {
            errln!("maknae: {}", crate::agent::LOGIN_EXPIRED);
            End::Failed
        }
        Ok(Exit::Bye | Exit::InputClosed) => End::Left,
        Err(e) => {
            errln!("maknae: {e}");
            End::Failed
        }
    }
}

/// The session's palette at its start, and what to say when the person's settings could not be used.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Skin {
    env: Env,
    palette: Palette,
    note: Option<String>,
}

/// Reads `ui.yaml` in `dir`. A file that cannot be used leaves the default and a note.
pub(crate) fn skin(dir: &Path, home: Option<&str>, env: Env) -> Skin {
    let (theme, refused) = match maknae_config::load_ui(dir) {
        Ok(file) => (file.theme, None),
        Err(ConfigError::InvalidUi(why)) => (None, Some(why)),
        Err(e) => (None, Some(e.to_string())),
    };
    let settings = UiSettings {
        theme,
        no_colour: env.no_colour,
    };
    let interface = compile(&settings);
    let unknown = settings.theme.filter(|_| interface.unknown_theme());
    let why = refused.or_else(|| {
        let names = text::palettes();
        unknown.map(|theme| format!("no palette is named {theme}; there are {names}"))
    });
    let palette = interface.palette();
    Skin {
        env,
        palette: palette.clone(),
        note: why.map(|why| {
            let file = crate::agent::shown(&dir.join(maknae_config::UI_FILE), home);
            format!("{file}: {why}. Using the {} palette.", palette.name)
        }),
    }
}

/// What the screen says of where the session runs: the working directory with
/// the home as `~`, and the repositories a request sent now would ask to bind.
pub(crate) fn facts(cwd: Option<&Path>, home: Option<&Path>, hints: &Hints) -> Facts {
    let directory = cwd.map_or_else(String::new, |cwd| {
        match home.and_then(|home| cwd.strip_prefix(home).ok()) {
            Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
            Some(rest) => format!("~/{}", rest.display()),
            None => cwd.display().to_string(),
        }
    });
    let chosen = choose(
        &[&hints.remotes],
        "",
        hints.forges.as_deref(),
        None,
        Some(ChooseBound::TASK),
    );
    Facts {
        directory,
        binds: chosen
            .bindings
            .into_iter()
            .map(|BindingRequest::Git(git)| git.base)
            .collect(),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    #![allow(clippy::disallowed_methods)]
    use super::{skin, Env, Skin};
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A terminal of 24-bit colour, with these values of `TERM` and `NO_COLOR`.
    pub(crate) fn env(term: &str, no_color: Option<&str>) -> Env {
        let truecolor = Some(OsStr::new("truecolor"));
        Env::of(truecolor, Some(OsStr::new(term)), no_color.map(OsStr::new))
    }

    /// A home of its own, with `.maknae/ui.yaml` in it.
    pub(crate) struct Home(PathBuf);

    impl Home {
        pub(crate) fn with_ui(yaml: &str) -> Home {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let home = std::env::temp_dir().join(format!(
                "maknae-ui-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let dir = home.join(".maknae");
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join(maknae_config::UI_FILE);
            std::fs::write(&file, yaml).unwrap();
            for (path, mode) in [(&dir, 0o700), (&file, 0o600)] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            Home(home)
        }

        pub(crate) fn skin(&self) -> Skin {
            self.skin_at(self.0.to_str().unwrap())
        }

        pub(crate) fn skin_on(&self, env: Env) -> Skin {
            skin(&self.0.join(".maknae"), self.0.to_str(), env)
        }

        pub(crate) fn skin_at(&self, home: &str) -> Skin {
            skin(&self.0.join(".maknae"), Some(home), env("xterm", None))
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{env, Home};
    use super::*;
    use maknae_client::ui::{find, Ink, DARK, LIGHT, PALETTES};
    use maknae_client::{Answer, Body, Notice, Op};
    use maknae_proto::{
        AgentEntry, AgentStanding, TaskCursor, TaskId, TaskRef, TaskState, TaskView,
    };

    fn entry(name: &str) -> AgentEntry {
        AgentEntry {
            agent: name.into(),
            standing: AgentStanding::Enrolled,
            waiting: 0,
            board: false,
        }
    }

    fn working(agent: &str) -> TaskView {
        TaskView {
            task: TaskRef::from_id(&TaskId([1; 16])),
            agent: agent.into(),
            state: TaskState::Working,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(1),
            bindings: vec![],
            reach: vec![],
        }
    }

    fn screen(names: &[&str]) -> (Screen, mpsc::UnboundedReceiver<Ask>, Conversation) {
        let entries: Vec<_> = names.iter().map(|name| entry(name)).collect();
        let (tx, rx) = mpsc::unbounded_channel();
        let desk = Desk::new(&entries, 0, names.first().copied());
        let conv = Conversation::new(1 << 20, 4096);
        let (env, palette) = (env("xterm", None), wearing("dark"));
        let screen = Screen::new(desk, tx, Instant::now(), env, palette);
        (screen, rx, conv)
    }

    fn wearing(name: &str) -> Palette {
        let (name, ink) = find(name).unwrap();
        Palette {
            name: name.into(),
            ink,
        }
    }

    #[tokio::test]
    async fn a_call_whose_agent_cannot_be_named_or_sent_is_answered_and_the_desk_goes_on() {
        let (mut unnamed, mut asks, mut conv) = screen(&["Bad Name"]);
        assert!(
            unnamed.pump(0, &mut conv),
            "the unnamed call was not answered here"
        );
        assert!(
            asks.try_recv().is_err(),
            "a call went out for a name the kernel refuses"
        );
        assert!(!unnamed.desk.in_flight(), "the call was left unanswered");
        let (mut gone, asks, mut conv) = screen(&["hobi"]);
        drop(asks);
        assert!(
            gone.pump(0, &mut conv),
            "the unsent call was not answered here"
        );
        assert!(
            !gone.desk.in_flight(),
            "a call that could not be sent was left unanswered"
        );
        let (mut sent, mut asks, mut conv) = screen(&["hobi"]);
        assert!(!sent.pump(0, &mut conv), "a sent call was answered here");
        assert!(
            matches!(asks.try_recv(), Ok(Ask::Agent(agent, Op::ListAll)) if agent.as_str() == "hobi")
        );
        assert!(sent.desk.in_flight());
    }

    #[tokio::test]
    async fn a_tick_that_answers_its_own_call_redraws() {
        let (mut gone, asks, mut conv) = screen(&["hobi"]);
        drop(asks);
        while gone.desk.tick(ms(gone.start), &mut conv) {}
        assert_eq!(
            gone.tick(&mut conv),
            Step::Changed,
            "the failure was not drawn"
        );
        let unreachable = crate::screen::HeaderState::Unreachable;
        assert_eq!(desk::summary(&gone.desk).state, unreachable);
        assert_eq!(gone.tick(&mut conv), Step::Unchanged);
    }

    /// Answers every call `screen` sends until none is due, its tasks read as `tasks`.
    fn answer_all(
        screen: &mut Screen,
        asks: &mut mpsc::UnboundedReceiver<Ask>,
        conv: &mut Conversation,
        tasks: &[TaskView],
    ) {
        screen.pump(0, conv);
        while let Ok(ask) = asks.try_recv() {
            let answer = match ask {
                Ask::Agent(_, Op::ListAll) => Answer::Tasks(tasks.to_vec()),
                Ask::Agent(_, Op::Poll { .. }) => Answer::Page(maknae_proto::TaskPage {
                    entries: tasks.to_vec(),
                    next: None,
                }),
                other => panic!("{other:?}"),
            };
            screen.event(Event::Done(Ok(answer), None), conv);
        }
    }

    #[tokio::test]
    async fn the_task_list_turns_its_indicator_every_tick_only_while_open_with_a_task() {
        let (mut busy, mut asks, mut conv) = screen(&["hobi"]);
        answer_all(&mut busy, &mut asks, &mut conv, &[working("hobi")]);
        assert_eq!(busy.pace(), Pace::Animating);
        while busy.desk.tick(0, &mut conv) {}
        assert_eq!(busy.tick(&mut conv), Step::Unchanged, "no list is open");
        assert_eq!(
            busy.submit(Zeroizing::new("/tasks".into()), &mut conv),
            Step::Changed
        );
        for _ in 0..3 {
            assert_eq!(
                busy.tick(&mut conv),
                Step::Changed,
                "the indicator stood still"
            );
        }
        assert_eq!(busy.dismiss(), Step::Changed);
        assert_eq!(busy.dismiss(), Step::Unchanged);
        assert_eq!(busy.tick(&mut conv), Step::Unchanged, "the list is closed");
        assert_eq!(
            busy.submit(Zeroizing::new("/agents".into()), &mut conv),
            Step::Changed
        );
        assert!(busy
            .listing()
            .is_some_and(|l| l.title.starts_with("Agents")));
        assert_eq!(
            busy.tick(&mut conv),
            Step::Unchanged,
            "the agent list has no indicator"
        );
        let (mut idle, mut asks, mut conv) = screen(&["hobi"]);
        answer_all(&mut idle, &mut asks, &mut conv, &[]);
        assert_eq!(idle.pace(), Pace::Open);
        idle.submit(Zeroizing::new("/tasks".into()), &mut conv);
        while idle.desk.tick(0, &mut conv) {}
        assert_eq!(idle.tick(&mut conv), Step::Unchanged, "no task is open");
        assert!(idle.listing().is_some_and(|l| l.title.starts_with("Tasks")));
        idle.desk.signed_out(&mut conv);
        assert_eq!(idle.pace(), Pace::Idle);
    }

    #[tokio::test]
    async fn every_menu_command_typed_into_the_session_is_known() {
        let menu = text::menu("/");
        assert_eq!(menu.len(), 11);
        for item in menu {
            let (mut screen, _asks, mut conv) = screen(&["hobi"]);
            screen.submit(Zeroizing::new(item.name.clone()), &mut conv);
            screen.desk.tick(0, &mut conv);
            let mut at = conv.first();
            while let Some(id) = at {
                let unknown = matches!(conv.body(id), Some(Body::Notice(Notice::UnknownCommand)));
                assert!(!unknown, "{} is answered as an unknown command", item.name);
                at = conv.next(id);
            }
        }
    }

    #[test]
    fn tab_completes_an_agent_after_at_and_a_command_after_a_slash() {
        let (screen, _asks, _conv) = screen(&["hobi", "jin", "jimin"]);
        assert_eq!(screen.complete("@ho"), Some("bi ".into()));
        assert_eq!(screen.complete("@j"), Some("i".into()));
        assert_eq!(screen.complete("/ag"), Some("ents ".into()));
        assert_eq!(screen.complete("ho"), None);
    }

    #[test]
    fn the_session_opens_with_reports_formatted() {
        let mut conv = Conversation::new(1 << 20, 4096);
        let id = crate::screen::rows::push_report(&mut conv, "**sentinel888** text");
        let mut page = page(conv, &["hobi".into()]);
        assert!(page.formatted());
        let mut rows = Vec::new();
        page.rows_of(id, 80, 1..2, &mut rows);
        let mut text = String::new();
        page.draw(id, &rows[0], &mut |_, c| {
            text.push(c);
            maknae_client::Flow::More
        });
        assert_eq!(text, "sentinel888 text");
    }

    #[test]
    fn a_named_palette_is_worn_and_nothing_is_said() {
        let (plain, no_colour) = (env("xterm", None), env("xterm", Some("1")));
        for (yaml, env, name) in [
            ("", plain, "dark"),
            ("theme: dark\n", plain, "dark"),
            ("theme: light\n", plain, "light"),
            ("", no_colour, "mono"),
            ("theme: light\n", no_colour, "light"),
        ] {
            let worn = Skin {
                env,
                palette: wearing(name),
                note: None,
            };
            assert_eq!(Home::with_ui(yaml).skin_on(env), worn, "{yaml:?}");
        }
        let absent = skin(Path::new("/nonexistent/sentinel-913"), None, plain);
        assert_eq!((absent.palette, absent.note), (wearing("dark"), None));
        assert_eq!(wearing("light").ink, Ink::Fixed(LIGHT));
    }

    #[tokio::test]
    async fn theme_opens_the_list_and_a_name_changes_what_the_next_frame_wears() {
        let (mut screen, mut asks, mut conv) = screen(&["hobi"]);
        let mut enter = |screen: &mut Screen, line: &str| {
            assert_eq!(
                screen.submit(Zeroizing::new(line.into()), &mut conv),
                Step::Changed,
                "{line}"
            );
        };
        enter(&mut screen, "/theme");
        let using = |screen: &Screen| {
            let rows = screen.listing().unwrap().rows;
            let mut used = rows.into_iter().filter(|row| row.text.ends_with("in use"));
            let one = used.next().unwrap().text;
            assert!(used.next().is_none());
            one.split(' ').next().unwrap().to_owned()
        };
        assert_eq!(using(&screen), "dark");
        for (name, ink) in PALETTES {
            enter(&mut screen, &format!("/theme {name}"));
            assert_eq!(screen.look(), screen.env.look(ink), "{name}");
            assert_eq!(using(&screen), name);
        }
        let worn = screen.look();
        enter(&mut screen, "/theme sentinel-889");
        assert_eq!(screen.look(), worn, "an unknown name changed the palette");
        while let Ok(ask) = asks.try_recv() {
            assert!(matches!(ask, Ask::Agent(_, Op::ListAll)), "{ask:?}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_used_wears_the_default_and_names_the_file_read() {
        for (yaml, why) in [
            (
                "theme: sentinel-913\n",
                "no palette is named sentinel-913; there are dark, light, contrast, seoul-night, catppuccin, gruvbox, system, mono",
            ),
            (
                "theme: 7\n",
                "'theme' must be the name of a palette: 1 to 32 ASCII letters, digits and '-'",
            ),
        ] {
            let home = Home::with_ui(yaml);
            let skin = home.skin();
            assert_eq!(skin.palette.ink, Ink::Fixed(DARK), "{yaml:?}");
            let want = format!("~/.maknae/ui.yaml: {why}. Using the dark palette.");
            assert_eq!(skin.note, Some(want));
            let note = home.skin_at("/home/sentinel-913").note.unwrap();
            assert!(note.starts_with('/'), "{note}");
            assert!(note.contains("/.maknae/ui.yaml: "), "{note}");
        }
        let policy = Home::with_ui("theme: light\npolicy: {}\n").skin();
        assert_eq!(policy.palette, wearing("dark"));
        assert!(policy.note.unwrap().contains("unknown key 'policy'"));
        let no_colour = Home::with_ui("theme: 7\n").skin_on(env("xterm", Some("1")));
        assert!(no_colour.note.unwrap().ends_with("Using the mono palette."));
    }
}
