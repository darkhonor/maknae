use super::session::SPIN_MS;
use crate::screen::escape::display_piece;
use crate::screen::escape::Safe;
use crate::screen::escape::DISPLAY_PIECE_MAX;
use crate::screen::{HeaderState, MenuItem};
use maknae_client::ui::PALETTES;
use maknae_client::{
    Body, Cause, Command, Escaper, Failure, Notice, Reason, Repo, Sent, Standing, Steer, Subject,
    TaskLine, Unbound, Untrusted, Who,
};
use maknae_proto::{
    Addressee, AgentEntry, AgentStanding, Attachment, Author, BoardDefect, BoardEntry, BoardHold,
    BoardReport, BoardSettings, BoardUnseen, EmptyReason, ForgeOp, ForgeOps, Media, PostKind,
    ReachSummary, TaskClose, TaskState,
};

pub const NO_AGENTS: &str = "no agents can be tasked by you";
pub const LIST_INCOMPLETE: &str = "the list may be incomplete; try again";
pub const HELD: &str = "on hold: its tasker or the agent was contained; an administrator can release it with maknae held release";
pub const CONNECTING: &str = "connecting";
pub const CONNECTED: &str = "connected";
pub const UNREACHABLE: &str = "kernel unreachable, retrying";
pub const UNREADABLE: &str = "kernel answer unreadable, retrying";
pub const CLOCK: &str = "the system clock reads before 1970; set the clock";
pub const MORE_NOTICES: &str = "more notices were not shown";
pub const LOGIN_STOPPED: &str = "not sent: your Vault login expired";
pub const LOGIN_ENDED: &str = "login expired";
pub const AWAY: &str = "while you were away";
pub const UNKNOWN_COMMAND: &str = "unknown command; /help lists them";
pub const CONVERSATION_FULL: &str =
    "unread reports fill the conversation: scroll down to read them, then send this again";
pub(crate) const NO_OPEN_TASKS: &str = "no open tasks";
pub(crate) const NOT_READ: &str = "tasks not read yet";
pub(crate) const MORE_TASKS: &str = ": /status lists every one";
pub(crate) const NOT_CHECKED: &str = "not checked";
pub(crate) const AN_AGENT: &str = "an agent";

const COMMANDS: [(&str, &str); 7] = [
    ("/add", "[n] <text>: add to task n, or the newest one"),
    ("/stop", "[n | all]: stop task n, the newest one, or all"),
    ("/drop", "[n]: drop task n, or the newest open task"),
    ("/status", "[n]: one task in full, or every open task"),
    ("/list", "every task you have with this agent"),
    ("/bye", "leave; tasks keep running and their reports wait"),
    ("/help", "the commands and keys"),
];

const SESSION_COMMANDS: [(&str, &str); 13] = [
    ("@name <text>", "give name one task; the address stays"),
    (
        "@name",
        "address name: plain text is then a task for that agent",
    ),
    ("/tasks", "your open tasks with every agent, held first"),
    ("/inbox", "read the reports that are waiting"),
    ("/agents", "the agents you can task"),
    (
        "/add",
        "[n] <text>: add to task n, or the addressed agent's newest one",
    ),
    (
        "/stop",
        "[n | all]: stop task n, the addressed agent's newest one, or all your work",
    ),
    (
        "/drop",
        "[n]: drop task n, or the addressed agent's newest open task",
    ),
    ("/status", "[n]: one task in full, or every open task"),
    ("/list", "every task you have with the addressed agent"),
    ("/theme", "[name]: list the palettes, or switch to one"),
    ("/bye", "leave; tasks keep running and their reports wait"),
    ("/help", "the commands and keys"),
];

const MENU: [(&str, &str); 11] = [
    ("/tasks", "your open tasks with every agent, held first"),
    ("/inbox", "read the reports that are waiting"),
    ("/agents", "the agents you can task"),
    ("/add", "[n] <text>: add to task n, or the newest one"),
    ("/stop", "[n | all]: stop task n, the newest one, or all"),
    ("/drop", "[n]: drop task n, or the newest open task"),
    ("/status", "[n]: one task in full, or every open task"),
    ("/list", "every task you have with the addressed agent"),
    ("/theme", "[name]: list the palettes, or switch to one"),
    ("/help", "the commands and keys"),
    ("/bye", "leave; tasks keep running and their reports wait"),
];

const KEYS: [&str; 6] = [
    "Enter sends; Ctrl-J starts a new line; plain text starts a new task",
    "Up/Down and the wheel scroll a line, PgUp/PgDn a page, Home/End the top and bottom",
    "Ctrl-A/E start and end, Ctrl-B/F and Alt-B/F move, Ctrl-U/K/W kill",
    "Ctrl-P/Ctrl-N recall this session's earlier requests",
    "Ctrl-C clears the line; twice on an empty line leaves",
    "Ctrl-D on an empty line leaves; Ctrl-Z suspends",
];

const SESSION_KEY: &str = "Ctrl-R shows reports formatted or as sent";

/// Every palette's name, in list order.
pub(crate) fn palettes() -> String {
    PALETTES.map(|(name, _)| name).join(", ")
}

/// What `/theme` says of a palette.
pub(crate) fn palette_words(name: &str) -> &'static str {
    match name {
        "dark" => "Maknae's purple and gold",
        "light" => "dark text on a light background",
        "contrast" => "the strongest contrast",
        "seoul-night" => "navy, violet, pink and river blue",
        "catppuccin" => "soft pastels",
        "gruvbox" => "warm and retro",
        "system" => "your terminal's own colours",
        "mono" => "no colour",
        _ => "",
    }
}

/// What a close notice says; the agent's text is never read for it.
pub fn close_line(close: TaskClose) -> &'static str {
    match close {
        TaskClose::Stopped => "stopped at your request",
        TaskClose::Dropped => "dropped",
        TaskClose::AgentGone => "the agent was removed",
        TaskClose::AgentLost => "the agent stopped responding",
        TaskClose::Withdrawn => "your authority to task this agent was withdrawn",
        TaskClose::ParentEnded => "the task that asked for it ended",
    }
}

/// The runbook's words for the header.
pub(crate) fn header_state(state: HeaderState) -> &'static str {
    match state {
        HeaderState::LoginEnded => LOGIN_ENDED,
        HeaderState::Unreachable => UNREACHABLE,
        HeaderState::Unreadable => UNREADABLE,
        HeaderState::Clock => CLOCK,
        HeaderState::Connecting => CONNECTING,
        HeaderState::Connected => CONNECTED,
    }
}

/// The spinner's frame at `at_ms`.
pub(crate) fn spin(at_ms: u64) -> char {
    let frame = SPINNER[usize::try_from(at_ms / SPIN_MS).unwrap_or(0) % SPINNER.len()];
    frame.chars().next().unwrap_or('·')
}

/// A task's number, state and elapsed time: its status row without the indicator.
pub(crate) fn task_words(task: &TaskLine) -> String {
    collect(|out| {
        out.task(task.number);
        out.put(" ");
        out.put(task.state.map_or("", state_word));
        out.put(" ");
        out.elapsed(task.elapsed_secs);
    })
}

/// `m:ss`, or `h:mm:ss` from an hour.
pub(crate) fn elapsed(secs: u64) -> String {
    collect(|out| out.elapsed(secs))
}

/// A notice that needs the person: one the screen marks as a warning.
pub(crate) fn warns(notice: &Notice) -> bool {
    match notice {
        Notice::Held(_)
        | Notice::State {
            state: TaskState::Held,
            ..
        }
        | Notice::StopAllApplied(false)
        | Notice::NotBound(_)
        | Notice::Withdrawn
        | Notice::AgentRemoved
        | Notice::AgentContained
        | Notice::ConversationFull
        | Notice::SignedOutNotSent
        | Notice::OutcomeUnknown(_)
        | Notice::NotSent { .. }
        | Notice::Refused
        | Notice::ReadFailed(_)
        | Notice::InboxFailed(_)
        | Notice::NobodyAddressed(None)
        | Notice::NotAnAgent
        | Notice::ListIncomplete
        | Notice::Undecided
        | Notice::NoLongerListed
        | Notice::InboxIncomplete
        | Notice::NoNumberYet
        | Notice::TasksNotRead
        | Notice::Unanswered(_)
        | Notice::UnexpectedAnswer
        | Notice::SignedOut => true,
        Notice::Submitted(_)
        | Notice::StartedBeside(_)
        | Notice::Added(_)
        | Notice::Stopped(_)
        | Notice::Dropped(_)
        | Notice::StoppedAll { .. }
        | Notice::StopAllApplied(true)
        | Notice::Bound { .. }
        | Notice::Status { .. }
        | Notice::Detail(..)
        | Notice::Listed { .. }
        | Notice::NoTasks
        | Notice::NoOpenTasks
        | Notice::State { .. }
        | Notice::NoSuchTask(_)
        | Notice::NoOpenTask(_)
        | Notice::ReadElsewhere(_)
        | Notice::Addressing
        | Notice::NobodyAddressed(Some(_))
        | Notice::NoReports
        | Notice::InboxReading(_)
        | Notice::BoardUnseen(_)
        | Notice::MoreNotShown
        | Notice::Help
        | Notice::UnknownCommand
        | Notice::Wearing(_)
        | Notice::UnknownPalette
        | Notice::Usage(_) => false,
    }
}

/// The pill's word for an agent's standing, when it is not enrolled.
pub(crate) fn standing_word(standing: Standing) -> Option<&'static str> {
    match standing {
        Standing::Enrolled => None,
        Standing::Removed => Some("removed"),
        Standing::Contained => Some("on hold"),
        Standing::Withdrawn => Some("no longer yours to task"),
    }
}

pub fn held_line() -> &'static str {
    HELD
}

pub fn state_word(state: TaskState) -> &'static str {
    match state {
        TaskState::Queued => "queued",
        TaskState::Working => "working",
        TaskState::Held => "held",
        TaskState::Reported => "reported",
        TaskState::Closed => "closed",
    }
}

pub(crate) const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub const ADD_USAGE: &str = "usage: /add [n] <text>";
pub const STOP_USAGE: &str = "usage: /stop [n | all]";
pub const DROP_USAGE: &str = "usage: /drop [n]";
pub const STATUS_USAGE: &str = "usage: /status [n]";
pub const LIST_USAGE: &str = "usage: /list";
pub const BYE_USAGE: &str = "usage: /bye";
pub const HELP_USAGE: &str = "usage: /help";
pub const AT_USAGE: &str = "usage: @name [text]";
pub const TASKS_USAGE: &str = "usage: /tasks";
pub const INBOX_USAGE: &str = "usage: /inbox";
pub const AGENTS_USAGE: &str = "usage: /agents";
pub const THEME_USAGE: &str = "usage: /theme [name]";

pub const STOP_ALL_UNKNOWN: &str =
    "stopping all of your work was refused or its outcome is unknown";

/// Hands a line on in its pieces, so no buffer holds it.
pub(super) struct Out<'a>(&'a mut dyn FnMut(&str));

impl std::fmt::Write for Out<'_> {
    fn write_str(&mut self, piece: &str) -> std::fmt::Result {
        (self.0)(piece);
        Ok(())
    }
}

impl Out<'_> {
    fn put(&mut self, piece: &str) {
        (self.0)(piece);
    }

    fn untrusted(&mut self, text: &Untrusted) {
        text.read(&mut Safe(&mut *self.0));
    }

    fn number(&mut self, n: impl std::fmt::Display) {
        use std::fmt::Write;
        let _ = write!(self, "{n}");
    }

    fn count(&mut self, n: u32, one: &str, many: &str) {
        self.number(n);
        self.put(" ");
        self.put(if n == 1 { one } else { many });
    }

    fn task(&mut self, n: u32) {
        self.put("#");
        self.number(n);
    }

    fn elapsed(&mut self, secs: u64) {
        use std::fmt::Write;
        let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
        let _ = if h > 0 {
            write!(self, "{h}:{m:02}:{s:02}")
        } else {
            write!(self, "{m}:{s:02}")
        };
    }

    fn repo(&mut self, repo: &Repo) {
        self.untrusted(&repo.server);
        self.put("/");
        self.untrusted(&repo.base);
        if let Some(n) = repo.change {
            self.put(" change ");
            self.number(n);
        }
    }

    fn ops(&mut self, ops: ForgeOps) {
        let mut first = true;
        for op in ForgeOp::ALL.into_iter().filter(|op| ops.contains(*op)) {
            if !first {
                self.put(", ");
            }
            first = false;
            self.put(op_word(op));
        }
        if first {
            self.put("none");
        }
    }

    fn reach(&mut self, reach: ReachSummary) {
        self.put("reach: ");
        self.ops(reach.base());
        if !reach.head().is_empty() {
            self.put("; head: ");
            self.ops(reach.head());
        }
        if let Some(why) = reach.why() {
            self.put(" (");
            self.put(empty_reason(why));
            self.put(")");
        }
    }

    fn unbound(&mut self, u: &Unbound) {
        self.put("not bound: ");
        match &u.subject {
            Subject::Host(s) | Subject::Written(s) => self.untrusted(s),
            Subject::Ref(repo) => self.repo(repo),
            Subject::More(k) => {
                self.number(k);
                self.put(" more candidates");
            }
        }
        self.put(": ");
        match u.reason {
            Reason::UnknownServer => self.put("unknown server"),
            Reason::NotHttps => self.put("not https"),
            Reason::AmbiguousShorthand => {
                self.put("ambiguous shorthand: more than one forge is known");
            }
            Reason::AmbiguousForge => {
                self.put("ambiguous forge: the host matches more than one forge");
            }
            Reason::OverTheBound => {
                self.put("over the bound of ");
                self.number(maknae_proto::TASK_BINDINGS_MAX);
                self.put(" bindings or ");
                self.number(maknae_proto::TASK_BINDING_REQUESTS_MAX_BYTES);
                self.put(" bytes");
            }
            Reason::NotInParent => self.put("not in the parent task"),
            Reason::NoForgeList => self.put("no forge list"),
            Reason::AmbiguousGitlabPath => self.put("ambiguous GitLab path"),
            Reason::NotListed => {
                self.put("notes past the first ");
                self.number(maknae_agent::hints::NOTES_MAX);
                self.put(" are not listed");
            }
        }
    }

    pub(super) fn outcome_unknown(&mut self, sent: Sent) {
        match sent {
            Sent::Submit => self.put("your request was refused or its outcome is unknown; it was not sent again, and the kernel is asked what it holds"),
            Sent::Add(n) => {
                self.put("adding to ");
                self.task(n);
                self.put(" was refused or its outcome is unknown; it was not sent again, and your tasks are read again");
            }
            Sent::Stop(n) => {
                self.put("stopping ");
                self.task(n);
                self.put(" was refused or its outcome is unknown; your tasks are read again");
            }
            Sent::Drop(n) => {
                self.put("dropping ");
                self.task(n);
                self.put(" was refused or its outcome is unknown; your tasks are read again");
            }
            Sent::StopAll => {
                self.put(STOP_ALL_UNKNOWN);
                self.put("; your tasks are read again");
            }
            Sent::Collect => self.put("collecting reports was refused or its outcome is unknown; reports already shown may be shown again"),
        }
    }

    fn stopped_all(&mut self, stopped: u32, dropped: u32, aborted: u32) {
        self.put("stopped all of your work: ");
        self.count(stopped, "working task", "working tasks");
        self.put(" stopped, ");
        self.count(dropped, "queued task", "queued tasks");
        self.put(" dropped, ");
        self.count(aborted, "submission", "submissions");
        self.put(" withdrawn");
    }

    fn stop_all_applied(&mut self, applied: bool) {
        self.put(match applied {
            true => "every connected component confirmed the stop",
            false => "some connected components have not yet confirmed the stop; the kernel keeps sending it until they do",
        });
    }

    fn board_unseen(&mut self, unseen: BoardUnseen) {
        self.put("board: ");
        match unseen {
            BoardUnseen::Exact(1) => self.put("1 unseen post"),
            BoardUnseen::Exact(n) => {
                self.number(n);
                self.put(" unseen posts");
            }
            BoardUnseen::Over => {
                self.number(maknae_proto::BOARD_UNSEEN_MAX);
                self.put("+ unseen posts");
            }
        }
        self.put("; run maknae board --new");
    }

    fn status(&mut self, task: &TaskLine, at_ms: u64) {
        let glyph = if task.running { spin(at_ms) } else { '·' };
        self.put(glyph.encode_utf8(&mut [0; 4]));
        self.put(" ");
        self.put(&task_words(task));
    }

    fn state(&mut self, task: u32, state: TaskState, close: Option<TaskClose>) {
        self.task(task);
        self.put(" ");
        self.put(state_word(state));
        if let Some(close) = close {
            self.put(": ");
            self.put(close_line(close));
        }
    }

    fn not_sent(&mut self, sent: Sent, cause: &Cause) {
        match cause {
            Cause::Unreachable => self.put("the kernel could not be reached"),
            Cause::Clock => self.put("the system clock reads before 1970"),
            Cause::Other(why) => self.untrusted(why),
        }
        self.put(match sent {
            Sent::Submit => "; your request was not sent",
            Sent::Add(_) | Sent::Stop(_) | Sent::Drop(_) | Sent::StopAll | Sent::Collect => {
                "; nothing was sent"
            }
        });
    }

    fn read_failed(&mut self, failure: &Failure) {
        match failure {
            Failure::Refused { .. } => self.put("the kernel refused it"),
            Failure::Unreachable { .. } => self.put("the kernel could not be reached; try again"),
            Failure::Unreadable => self.put("the kernel's answer could not be read; try again"),
            Failure::Clock => {
                self.put("the system clock reads before 1970; set the clock, then try again");
            }
            Failure::NotSent(why) => self.untrusted(why),
        }
    }

    fn unanswered(&mut self, n: u32) {
        match n {
            1 => self.put(
                "1 request is not yet sent or answered: /bye or Ctrl-D again leaves without it",
            ),
            n => {
                self.number(n);
                self.put(" requests are not yet sent or answered: /bye or Ctrl-D again leaves without them");
            }
        }
    }

    fn help(&mut self, commands: &[(&str, &str)]) {
        for (i, (name, help)) in commands.iter().enumerate() {
            if i > 0 {
                self.put("\n");
            }
            self.put(name);
            self.put(" ");
            self.put(help);
        }
        for key in KEYS {
            self.put("\n");
            self.put(key);
        }
    }
}

/// The pieces `write` hands on, as one line.
pub(super) fn collect(write: impl FnOnce(&mut Out<'_>)) -> String {
    let mut line = String::new();
    write(&mut Out(&mut |piece| line.push_str(piece)));
    line
}

/// What the terminal writes for each entry, beside the entry's own text.
#[derive(Clone, Debug)]
pub(crate) struct Words {
    /// Every agent's name by `Who`, made safe to display.
    names: Vec<String>,
    /// A session over every agent, with the session's `/help`.
    desk: bool,
}

impl Words {
    /// Line mode's: one agent, line mode's `/help`.
    pub(crate) fn new(agent: &str) -> Words {
        Words {
            names: vec![safe(agent)],
            desk: false,
        }
    }

    /// The session's over every agent in `names`.
    pub(crate) fn desk(names: &[String]) -> Words {
        let mut words = Words {
            names: Vec::new(),
            desk: true,
        };
        words.learn(names);
        words
    }

    /// Takes the names in `names` past those it has.
    pub(crate) fn learn(&mut self, names: &[String]) {
        let known = self.names.len();
        self.names
            .extend(names.iter().skip(known).map(|name| safe(name)));
    }

    /// The agent's name, made safe to display.
    pub(crate) fn agent(&self) -> &str {
        self.name(None)
    }

    fn name(&self, who: Option<Who>) -> &str {
        let name = match who {
            Some(who) => self.names.get(usize::from(who.0)),
            None if self.desk => None,
            None => self.names.first(),
        };
        name.map_or("", String::as_str)
    }

    /// Whom a request is for, as its head row names them: the agent and, for
    /// an add, its task; only over every agent.
    pub(crate) fn to(&self, who: Option<Who>, body: &Body) -> Option<(&str, Option<u32>)> {
        match body {
            Body::Request { add_to } if self.desk => who.map(|who| (self.name(Some(who)), *add_to)),
            Body::Request { .. }
            | Body::Report { .. }
            | Body::Closed { .. }
            | Body::Notice(_)
            | Body::Note => None,
        }
    }

    /// Hands `to` the line written for `body`, in order: a notice or a close
    /// whole, the head of a report, nothing for a request or a note. An agent
    /// it names is `who`'s. Text Maknae did not write goes through [`Safe`].
    pub(crate) fn line(&self, who: Option<Who>, body: &Body, to: &mut dyn FnMut(&str)) {
        let mut out = Out(to);
        let agent = self.name(who);
        match body {
            Body::Request { .. } | Body::Note => {}
            Body::Report { task, away } => head(&mut out, agent, *task, *away),
            Body::Closed { task, away, close } => {
                head(&mut out, agent, *task, *away);
                out.put(close_line(*close));
            }
            Body::Notice(notice) => self.notice(&mut out, agent, notice),
        }
    }

    fn notice(&self, out: &mut Out<'_>, agent: &str, notice: &Notice) {
        match notice {
            Notice::Submitted(n) => {
                out.task(*n);
                out.put(" submitted");
            }
            Notice::StartedBeside(n) => {
                out.put("started a new task ");
                out.task(*n);
                out.put(" (use /add <n> to add to a running one)");
            }
            Notice::Added(n) => {
                out.put("added to ");
                out.task(*n);
            }
            Notice::Stopped(n) => {
                out.put("stopped ");
                out.task(*n);
            }
            Notice::Dropped(n) => {
                out.put("dropped ");
                out.task(*n);
            }
            Notice::StoppedAll {
                stopped,
                dropped,
                aborted,
            } => out.stopped_all(*stopped, *dropped, *aborted),
            Notice::StopAllApplied(applied) => out.stop_all_applied(*applied),
            Notice::Bound { repo, reach } => {
                out.put("bound: ");
                out.repo(repo);
                if let Some(reach) = reach {
                    out.put("; ");
                    out.reach(*reach);
                }
            }
            Notice::NotBound(unbound) => out.unbound(unbound),
            Notice::Status { task, at_ms } => out.status(task, *at_ms),
            Notice::Detail(n, None) => out.task(*n),
            Notice::Detail(n, Some(detail)) => {
                out.state(*n, detail.state, detail.close);
                out.put(" · ");
                out.elapsed(detail.elapsed_secs);
                out.put(" elapsed · ");
                out.count(detail.actions, "action", "actions");
                for (i, repo) in detail.bound.iter().enumerate() {
                    out.put(if i == 0 { " · bound: " } else { ", " });
                    out.repo(repo);
                }
            }
            Notice::Listed { task, state, close } => out.state(*task, *state, *close),
            Notice::NoTasks => {
                out.put("you have no tasks with ");
                out.put(agent);
            }
            Notice::NoOpenTasks => out.put(NO_OPEN_TASKS),
            Notice::State { task, state } => out.state(*task, *state, None),
            Notice::Held(n) => {
                out.task(*n);
                out.put(" ");
                out.put(HELD);
            }
            Notice::NoSuchTask(n) => {
                out.put("there is no task ");
                out.task(*n);
            }
            Notice::NoOpenTask(steer) => {
                out.put("there is no open task to ");
                out.put(match steer {
                    Steer::Add => "add to",
                    Steer::Stop => "stop",
                    Steer::Drop => "drop",
                });
            }
            Notice::Withdrawn => {
                out.put("you can no longer task ");
                out.put(agent);
            }
            Notice::AgentRemoved => {
                out.put(agent);
                out.put(" was removed");
            }
            Notice::AgentContained => {
                out.put(agent);
                out.put(" is on hold because it was contained");
            }
            Notice::ConversationFull => out.put(CONVERSATION_FULL),
            Notice::SignedOutNotSent => out.put(LOGIN_STOPPED),
            Notice::OutcomeUnknown(sent) => out.outcome_unknown(*sent),
            Notice::NotSent { sent, cause } => out.not_sent(*sent, cause),
            Notice::Refused => out.put("the kernel refused it"),
            Notice::ReadFailed(failure) => out.read_failed(failure),
            Notice::ReadElsewhere(n) => {
                out.task(*n);
                out.put(": its report was collected elsewhere");
            }
            Notice::InboxFailed(failure) => {
                out.put("could not read ");
                out.put(agent);
                out.put("'s reports: ");
                out.read_failed(failure);
            }
            Notice::Addressing => {
                out.put("addressing ");
                out.put(agent);
                out.put(": plain text is now a task for ");
                out.put(agent);
            }
            Notice::NobodyAddressed(None) => out.put(
                "not sent: nobody is addressed; begin with @name, or enter @name alone to address an agent",
            ),
            Notice::NobodyAddressed(Some(Command::List)) => {
                out.put("nobody is addressed: enter @name first");
            }
            Notice::NobodyAddressed(Some(_)) => {
                out.put("nobody is addressed: enter @name first, or give a task number");
            }
            Notice::NotAnAgent => out.put(
                "not sent: no agent of that name; /agents lists yours. To send text that begins with @, put a space before it",
            ),
            Notice::ListIncomplete => {
                out.put("not sent: could not check every agent right now; try again");
            }
            Notice::Undecided => {
                out.put("not sent: the kernel could not decide whether you can task ");
                out.put(agent);
                out.put("; try again");
            }
            Notice::NoLongerListed => {
                out.put(agent);
                out.put(" is no longer on your agent list; nobody is addressed");
            }
            Notice::NoReports => out.put("no reports are waiting"),
            Notice::NoNumberYet => out.put(
                "not done: your last request has no task number yet; try again, or give a number",
            ),
            Notice::TasksNotRead => {
                out.put("not every agent's tasks have been read yet; try again");
            }
            Notice::InboxIncomplete => {
                out.put("could not check every agent for reports; enter /inbox again");
            }
            Notice::InboxReading(1) => {
                out.put("1 report for you is at the kernel; if it is not here yet, it follows");
            }
            Notice::InboxReading(n) => {
                out.put(&format!(
                    "{n} reports for you are at the kernel; those not here yet follow as you read"
                ));
            }
            Notice::Unanswered(n) => out.unanswered(*n),
            Notice::UnexpectedAnswer => {
                out.put("the kernel answered with something other than what was asked");
            }
            Notice::BoardUnseen(unseen) => out.board_unseen(*unseen),
            Notice::SignedOut => out.put(crate::agent::LOGIN_EXPIRED),
            Notice::MoreNotShown => out.put(MORE_NOTICES),
            Notice::Help if self.desk => {
                out.help(&SESSION_COMMANDS);
                out.put("\n");
                out.put(SESSION_KEY);
            }
            Notice::Help => out.help(&COMMANDS),
            Notice::UnknownCommand => out.put(UNKNOWN_COMMAND),
            Notice::Wearing(name) => {
                out.put("using the ");
                out.put(name);
                out.put(" palette for this session");
            }
            Notice::UnknownPalette => {
                out.put("no palette of that name; there are ");
                out.put(&palettes());
            }
            Notice::Usage(command) => out.put(match command {
                Command::Add => ADD_USAGE,
                Command::Stop => STOP_USAGE,
                Command::Drop => DROP_USAGE,
                Command::Status => STATUS_USAGE,
                Command::List => LIST_USAGE,
                Command::Bye => BYE_USAGE,
                Command::Help => HELP_USAGE,
                Command::At => AT_USAGE,
                Command::Tasks => TASKS_USAGE,
                Command::Inbox => INBOX_USAGE,
                Command::Agents => AGENTS_USAGE,
                Command::Theme => THEME_USAGE,
            }),
        }
    }
}

/// A report's or a close's head: its agent and task.
fn head(out: &mut Out<'_>, agent: &str, task: u32, away: bool) {
    out.put(agent);
    out.put(" ");
    out.task(task);
    if away {
        out.put(" · ");
        out.put(AWAY);
    }
    out.put("\n");
}

/// What a stop of all the person's own work did.
pub fn stopped_all_lines(all: &maknae_proto::StoppedAllView) -> [String; 2] {
    [
        collect(|out| out.stopped_all(all.stopped, all.dropped, all.aborted)),
        collect(|out| out.stop_all_applied(all.applied)),
    ]
}

pub fn not_sent(n: usize, agent: &str) -> String {
    match n {
        1 => format!("1 request was not sent; it was not given to {agent}"),
        n => format!("{n} requests were not sent; they were not given to {agent}"),
    }
}

pub fn not_taken(n: usize) -> String {
    match n {
        1 => "1 request was refused, not sent, or of unknown outcome".into(),
        n => format!("{n} requests were refused, not sent, or of unknown outcome"),
    }
}

/// `s` with every character a terminal would act on made visible.
pub fn safe(s: &str) -> String {
    let mut out = String::new();
    Safe(&mut |piece| out.push_str(piece)).raw(s);
    out
}

/// `s` on one line: a line break or carriage return becomes a space, then [`safe`].
pub fn one_line(s: &str) -> String {
    safe(&s.replace(['\n', '\r'], " "))
}

/// One `maknae agent list` line per entry, then the incomplete-list line.
pub fn agent_list_lines(entries: &[AgentEntry], undecided: u32) -> Vec<String> {
    let mut lines: Vec<String> = entries
        .iter()
        .map(|e| safe(&e.agent) + &agent_words(e.standing, e.board, e.waiting))
        .collect();
    if undecided > 0 {
        lines.push(LIST_INCOMPLETE.into());
    } else if lines.is_empty() {
        lines.push(NO_AGENTS.into());
    }
    lines
}

/// What `maknae agent list` says of an agent after its name.
pub(crate) fn agent_words(standing: AgentStanding, board: bool, waiting: u32) -> String {
    let mut words = String::new();
    if board {
        words.push_str("  board on");
    }
    let standing = match standing {
        AgentStanding::Enrolled => None,
        AgentStanding::Removed => Some("removed"),
        AgentStanding::Contained => Some("on hold: contained"),
        AgentStanding::Withdrawn => Some("you can no longer task this agent"),
        AgentStanding::Undecided => Some("could not be checked right now"),
    };
    if let Some(standing) = standing {
        words.push_str(&format!("  ({standing})"));
    }
    match waiting {
        0 => {}
        1 => words.push_str("  1 report waiting"),
        n => words.push_str(&format!("  {n} reports waiting")),
    }
    words
}

pub fn board_settings_lines(s: &BoardSettings) -> Vec<String> {
    let on_off = |on: bool| if on { "on" } else { "off" };
    let report = match s.report {
        BoardReport::Off => "off",
        BoardReport::Summary => "summary",
        BoardReport::Every => "every",
    };
    vec![
        format!("enabled      {}", on_off(s.enabled)),
        format!("report       {report}"),
    ]
}

fn posts(n: u64) -> String {
    match n {
        1 => "1 post".into(),
        n => format!("{n} posts"),
    }
}

pub fn board_cleared_line(removed: u64, more: bool) -> String {
    match (removed, more) {
        (0, false) => "the board has no posts to clear".into(),
        (n, false) => format!("cleared {}", posts(n)),
        (0, true) => "cleared no posts; more remain, run maknae board clear again".into(),
        (n, true) => format!(
            "cleared {}; more remain, run maknae board clear again",
            posts(n)
        ),
    }
}

pub fn board_stopped_line(removed: u64) -> String {
    format!("cleared {} before stopping", posts(removed))
}

pub const BOARD_NO_POSTS: &str = "no posts";
pub const BOARD_OLDER: &str = "older posts remain; run maknae board --all to see them";
const BOARD_LIST_NOT_READ: &str = "the board could not be read; try again";

pub fn board_list_stopped_line(listed: u64) -> String {
    format!(
        "stopped after {} requests and {}; older posts remain",
        crate::board::BOARD_LIST_REQUESTS_MAX,
        posts(listed)
    )
}

/// One line: no body text, and every field the kernel sent through [`one_line`].
/// `reply_seq` is the sequence of the post `in_reply_to` names, when it is among those fetched.
pub fn board_entry_header(e: &BoardEntry, reply_seq: Option<u64>) -> String {
    let maknae_proto::Labels {} = &e.post.labels;
    let Author::Agent(author) = &e.post.author;
    let to = match &e.post.draft.to {
        Addressee::Board => "board".to_owned(),
        Addressee::Agents(ids) => format!(
            "agents: {}",
            ids.iter()
                .map(|id| one_line(id))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let at = maknae_proto::epoch_to_rfc3339(u64::try_from(e.post.at_secs).unwrap_or(0), 0);
    let mut line = format!(
        "#{}  {at}  {}  to {to}  {}",
        e.seq,
        one_line(author),
        one_line(e.post.draft.kind.as_str())
    );
    if let Some(task) = e.post.task {
        line.push_str(&format!("  task {}", one_line(&task.to_string())));
    }
    match (e.post.draft.in_reply_to, reply_seq) {
        (Some(_), Some(seq)) => line.push_str(&format!("  reply to #{seq}")),
        (Some(id), None) => line.push_str(&format!("  reply to {}", one_line(&id.to_string()))),
        (None, _) => {}
    }
    for hold in &e.held {
        line.push_str(match hold {
            BoardHold::Author => "  HELD (author contained)",
            BoardHold::Person => "  HELD (you were contained)",
        });
    }
    line
}

/// The attachment's label, media and size; never its content.
pub fn board_attachment_line(a: &Attachment) -> String {
    let media = match a.media {
        Media::TextPlain => "text/plain",
        Media::TextMarkdown => "text/markdown",
        Media::TextDiff => "text/x-diff",
    };
    format!(
        "  attachment {}  {media}  {} bytes",
        one_line(&a.label),
        a.content.expose().len()
    )
}

/// `text` one line per `\n`-separated piece, each after `indent` and escaped by
/// [`display_piece`] character by character, so no copy of `text` is made.
pub fn write_board_text(
    out: &mut dyn std::io::Write,
    indent: &str,
    text: &str,
) -> std::io::Result<()> {
    let mut buf = zeroize::Zeroizing::new([0; DISPLAY_PIECE_MAX]);
    for piece in text.split('\n') {
        out.write_all(indent.as_bytes())?;
        for c in piece.chars() {
            out.write_all(display_piece(c, &mut buf).as_bytes())?;
        }
        out.write_all(b"\n")?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardCommand {
    List,
    Settings,
    Clear,
    Seen,
}

pub const BOARD_SEEN: &str = "every post on your board is marked seen";
pub const BOARD_WATCH_MARK_UNKNOWN: &str =
    "the mark may not have moved; the same posts may print again";
pub const BOARD_WATCH_OFF: &str =
    "board reporting is off; turn it on with maknae board settings --report summary or --report every";

const KINDS: [PostKind; 4] = [
    PostKind::Note,
    PostKind::Question,
    PostKind::Answer,
    PostKind::Intent,
];

fn kind_rank(kind: PostKind) -> usize {
    match kind {
        PostKind::Note => 0,
        PostKind::Question => 1,
        PostKind::Answer => 2,
        PostKind::Intent => 3,
    }
}

pub const BOARD_WATCH_BACKLOG: &str = "too many posts are unseen to watch from here; run maknae board --new to read them or maknae board seen to skip them";

pub fn board_unseen_line(u: BoardUnseen) -> Option<String> {
    match u {
        BoardUnseen::Exact(0) => None,
        BoardUnseen::Exact(_) | BoardUnseen::Over => Some(collect(|out| out.board_unseen(u))),
    }
}

/// Counts by author and by kind; every author id through [`one_line`], and no body is read.
pub fn board_summary_line(entries: &[BoardEntry]) -> String {
    let mut authors = std::collections::BTreeMap::<&str, u64>::new();
    let mut kinds = [0u64; KINDS.len()];
    for e in entries {
        let Author::Agent(author) = &e.post.author;
        *authors.entry(author).or_default() += 1;
        kinds[kind_rank(e.post.draft.kind)] += 1;
    }
    let new_posts = match entries.len() {
        1 => "1 new post".to_owned(),
        n => format!("{n} new posts"),
    };
    format!(
        "board: {new_posts}; by author: {}; by kind: {}",
        authors
            .iter()
            .map(|(author, n)| format!("{} {n}", one_line(author)))
            .collect::<Vec<_>>()
            .join(", "),
        KINDS
            .iter()
            .zip(kinds)
            .filter(|(_, n)| *n > 0)
            .map(|(kind, n)| format!("{} {n}", kind.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub fn board_unknown_line(command: BoardCommand) -> &'static str {
    match command {
        BoardCommand::List => BOARD_LIST_NOT_READ,
        BoardCommand::Settings => {
            "the outcome is unknown; run maknae board settings to see what is in force"
        }
        BoardCommand::Clear => "the outcome is unknown; run maknae board clear again",
        BoardCommand::Seen => "the outcome is unknown; run maknae board seen again",
    }
}

pub fn board_refused_line(defect: BoardDefect, command: BoardCommand) -> String {
    match defect {
        BoardDefect::TryAgain => match command {
            BoardCommand::List => BOARD_LIST_NOT_READ.into(),
            BoardCommand::Settings | BoardCommand::Seen => {
                "the board store did not do it; try again".into()
            }
            BoardCommand::Clear => "the clear stopped; run maknae board clear again".into(),
        },
        BoardDefect::OutcomeUnknown => board_unknown_line(command).into(),
        BoardDefect::Full | BoardDefect::AuthorAtCap | BoardDefect::NoSuchPost => format!(
            "the kernel refused: {}",
            maknae_proto::board_refused_message(defect)
        ),
    }
}

pub fn not_an_agent(name: &str) -> String {
    format!(
        "maknae: {} is not an agent you can task; see maknae agent list",
        safe(name)
    )
}

pub fn undecided_agent(name: &str) -> String {
    format!(
        "maknae: the kernel could not decide whether you can task {}; try again",
        safe(name)
    )
}

pub fn past_the_list(name: &str) -> String {
    let name = safe(name);
    format!(
        "maknae: a session lists the first {} agents and {name} is not among them; without a terminal, maknae agent {name} tasks it",
        maknae_client::AGENTS_MAX
    )
}

pub const LIST_INCOMPLETE_REFUSAL: &str =
    "maknae: could not check every agent right now; try again";

pub fn unbound_line(u: &Unbound) -> String {
    collect(|out| out.unbound(u))
}

fn op_word(op: ForgeOp) -> &'static str {
    match op {
        ForgeOp::Read => "read",
        ForgeOp::Review => "review",
        ForgeOp::IssueWrite => "write issues",
        ForgeOp::PushHead => "push",
        ForgeOp::Merge => "merge",
    }
}

fn empty_reason(why: EmptyReason) -> &'static str {
    match why {
        EmptyReason::HeadGone => "the change's head repository is gone",
        EmptyReason::AgentNotCovered => "the agent's credential does not cover it",
        EmptyReason::NoForgeCredential => "no forge credential observed it",
        EmptyReason::NoReachCheck => "this forge has no reach check",
    }
}

/// The session's ten slash commands that begin with `prefix`.
pub fn menu(prefix: &str) -> Vec<MenuItem> {
    MENU.iter()
        .filter(|(name, _)| name.starts_with(prefix))
        .map(|(name, help)| MenuItem {
            name: (*name).into(),
            help: (*help).into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::testing::{outcome_unknown_line, untrusted};
    use super::*;
    use maknae_proto::Binding;

    fn notice_line(notice: &Notice) -> String {
        let mut line = String::new();
        Words::new("hobi").line(None, &Body::Notice(notice.clone()), &mut |piece| {
            line.push_str(piece)
        });
        line
    }

    fn echo_lines(
        bindings: &[Binding],
        reach: &[ReachSummary],
        unbound: &[Unbound],
    ) -> Vec<String> {
        use super::super::session::Session;
        use crate::screen::rows::shown;
        use maknae_client::{Answer, Conversation, Flow, Op, Standing};
        use maknae_proto::{TaskCursor, TaskId, TaskRef, TaskReportPage, TaskView};
        let mut conv = Conversation::new(1 << 20, 4096);
        let mut session = Session::new("hobi", Standing::Enrolled, false);
        let _ = session.next_op(0, &conv);
        let none = TaskReportPage {
            entries: vec![],
            next: None,
        };
        session.done(Ok(Answer::Reports(none)), 0, &mut conv);
        let _ = session.next_op(0, &conv);
        session.done(Ok(Answer::Tasks(vec![])), 0, &mut conv);
        session.enter(zeroize::Zeroizing::new("go".into()), 0, &mut conv);
        assert!(matches!(session.next_op(0, &conv), Some(Op::Submit { .. })));
        let view = TaskView {
            task: TaskRef::from_id(&TaskId([1; 16])),
            agent: "hobi".into(),
            state: TaskState::Queued,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(1),
            bindings: bindings.to_vec(),
            reach: reach.to_vec(),
        };
        session.done(Ok(Answer::Submitted(view, unbound.to_vec())), 0, &mut conv);
        let mut lines: Vec<String> = std::iter::successors(conv.first(), |id| conv.next(*id))
            .map(|id| {
                let mut line = String::new();
                shown(&conv, session.words(), id, &mut |piece| {
                    line.push_str(piece);
                    Flow::More
                });
                line
            })
            .collect();
        assert_eq!(lines[..2], ["go", "#1 submitted"]);
        lines.split_off(2)
    }

    #[test]
    fn the_unseen_line_says_exact_singular_plural_and_over() {
        assert_eq!(board_unseen_line(BoardUnseen::Exact(0)), None);
        assert_eq!(
            board_unseen_line(BoardUnseen::Exact(1)).as_deref(),
            Some("board: 1 unseen post; run maknae board --new")
        );
        assert_eq!(
            board_unseen_line(BoardUnseen::Exact(2)).as_deref(),
            Some("board: 2 unseen posts; run maknae board --new")
        );
        assert_eq!(
            board_unseen_line(BoardUnseen::Exact(3)).as_deref(),
            Some("board: 3 unseen posts; run maknae board --new")
        );
        assert_eq!(
            board_unseen_line(BoardUnseen::Exact(32)).as_deref(),
            Some("board: 32 unseen posts; run maknae board --new")
        );
        assert_eq!(
            board_unseen_line(BoardUnseen::Over).as_deref(),
            Some("board: 32+ unseen posts; run maknae board --new")
        );
    }

    #[test]
    fn board_settings_print_enabled_and_report_only() {
        assert_eq!(
            board_settings_lines(&BoardSettings::default()),
            ["enabled      off", "report       off"]
        );
    }

    #[test]
    fn board_settings_print_one_padded_line_each() {
        let lines = |enabled, report| board_settings_lines(&BoardSettings { enabled, report });
        assert_eq!(
            lines(false, BoardReport::Off),
            ["enabled      off", "report       off"]
        );
        assert_eq!(
            lines(true, BoardReport::Summary),
            ["enabled      on", "report       summary"]
        );
        assert_eq!(
            lines(false, BoardReport::Every),
            ["enabled      off", "report       every"]
        );
    }

    #[test]
    fn board_cleared_line_counts_and_says_when_more_remain() {
        let more = "; more remain, run maknae board clear again";
        assert_eq!(
            board_cleared_line(0, false),
            "the board has no posts to clear"
        );
        assert_eq!(board_cleared_line(1, false), "cleared 1 post");
        assert_eq!(board_cleared_line(2, false), "cleared 2 posts");
        assert_eq!(
            board_cleared_line(0, true),
            format!("cleared no posts{more}")
        );
        assert_eq!(board_cleared_line(1, true), format!("cleared 1 post{more}"));
        assert_eq!(
            board_cleared_line(69, true),
            format!("cleared 69 posts{more}")
        );
        assert_eq!(
            board_cleared_line(u64::MAX, false),
            "cleared 18446744073709551615 posts"
        );
    }

    #[test]
    fn board_stopped_line_counts() {
        assert_eq!(board_stopped_line(1), "cleared 1 post before stopping");
        assert_eq!(board_stopped_line(2), "cleared 2 posts before stopping");
    }

    #[test]
    fn board_refusals_name_the_defect_and_the_command() {
        use BoardCommand::{Clear, Settings};
        use BoardDefect::*;
        assert_eq!(
            board_refused_line(TryAgain, Settings),
            "the board store did not do it; try again"
        );
        assert_eq!(
            board_refused_line(TryAgain, Clear),
            "the clear stopped; run maknae board clear again"
        );
        for command in [Settings, Clear] {
            assert_eq!(
                board_refused_line(Full, command),
                "the kernel refused: board full"
            );
            assert_eq!(
                board_refused_line(AuthorAtCap, command),
                "the kernel refused: author at cap"
            );
            assert_eq!(
                board_refused_line(NoSuchPost, command),
                "the kernel refused: no such post"
            );
        }
        assert_eq!(
            board_refused_line(OutcomeUnknown, Settings),
            "the outcome is unknown; run maknae board settings to see what is in force"
        );
        assert_eq!(
            board_refused_line(OutcomeUnknown, Clear),
            "the outcome is unknown; run maknae board clear again"
        );
    }

    #[test]
    fn board_unknown_lines_per_command() {
        assert_eq!(
            board_unknown_line(BoardCommand::Settings),
            "the outcome is unknown; run maknae board settings to see what is in force"
        );
        assert_eq!(
            board_unknown_line(BoardCommand::Clear),
            "the outcome is unknown; run maknae board clear again"
        );
    }

    #[test]
    fn a_seen_refusal_shares_the_settings_lines_and_names_seen_again() {
        use BoardDefect::*;
        assert_eq!(
            board_refused_line(TryAgain, BoardCommand::Seen),
            "the board store did not do it; try again"
        );
        assert_eq!(
            board_refused_line(OutcomeUnknown, BoardCommand::Seen),
            "the outcome is unknown; run maknae board seen again"
        );
        assert_eq!(
            board_unknown_line(BoardCommand::Seen),
            "the outcome is unknown; run maknae board seen again"
        );
        assert_eq!(
            board_refused_line(Full, BoardCommand::Seen),
            "the kernel refused: board full"
        );
    }

    fn of_kind(seq: u64, author: &str, kind: PostKind) -> BoardEntry {
        let mut e = board_entry(seq, author, Addressee::Board);
        e.post.draft.kind = kind;
        e
    }

    #[test]
    fn each_kind_sits_at_its_rank() {
        for (rank, kind) in KINDS.iter().enumerate() {
            assert_eq!(kind_rank(*kind), rank, "{kind:?}");
        }
        assert_eq!(
            KINDS.map(PostKind::as_str),
            ["note", "question", "answer", "intent"]
        );
    }

    #[test]
    fn a_summary_counts_authors_ascending_and_kinds_in_their_order() {
        use PostKind::*;
        assert_eq!(
            board_summary_line(&[of_kind(1, "jin", Note)]),
            "board: 1 new post; by author: jin 1; by kind: note 1"
        );
        let entries = [
            of_kind(1, "zed", Intent),
            of_kind(2, "jin", Answer),
            of_kind(3, "hobi", Question),
            of_kind(4, "jin", Note),
            of_kind(5, "zed", Intent),
            of_kind(6, "hobi", Answer),
            of_kind(7, "hobi", Note),
        ];
        assert_eq!(
            board_summary_line(&entries),
            "board: 7 new posts; by author: hobi 3, jin 2, zed 2; by kind: note 2, question 1, answer 2, intent 2"
        );
        assert_eq!(
            board_summary_line(&[of_kind(1, "a", Intent), of_kind(2, "b", Question)]),
            "board: 2 new posts; by author: a 1, b 1; by kind: question 1, intent 1"
        );
    }

    #[test]
    fn a_summary_escapes_each_author_and_reads_no_body() {
        let mut e = of_kind(1, "x\u{1b}[2J\ny", PostKind::Note);
        e.post.draft.body = secret("sentinel-715-body\u{1b}");
        let line = board_summary_line(&[e]);
        assert_eq!(
            line,
            "board: 1 new post; by author: x\\u{001b}[2J y 1; by kind: note 1"
        );
        assert!(!line.contains("sentinel-715-body"));
    }

    fn secret(s: &str) -> maknae_proto::SecretText {
        maknae_proto::SecretText::from(zeroize::Zeroizing::new(s.into()))
    }

    fn board_entry(seq: u64, author: &str, to: Addressee) -> BoardEntry {
        BoardEntry {
            seq,
            post: maknae_proto::Post {
                id: maknae_proto::PostId([u8::try_from(seq).unwrap_or(0xff); 16]),
                author: Author::Agent(author.into()),
                task: None,
                at_secs: 1_795_654_923,
                labels: maknae_proto::Labels {},
                draft: maknae_proto::PostDraft {
                    kind: maknae_proto::PostKind::Note,
                    to,
                    in_reply_to: None,
                    body: secret("hello"),
                    attachments: vec![],
                },
            },
            held: vec![],
        }
    }

    fn written(indent: &str, text: &str) -> Vec<u8> {
        let mut out = vec![];
        write_board_text(&mut out, indent, text).unwrap();
        out
    }

    #[test]
    fn one_line_turns_breaks_into_spaces_then_escapes() {
        assert_eq!(one_line("a\nb\r\nc\u{1b}d"), "a b  c\\u{001b}d");
        assert_eq!(one_line("plain"), "plain");
    }

    #[test]
    fn board_text_escapes_every_control_and_splits_lines() {
        assert_eq!(
            written("    ", "a\u{1b}[31mb\r\n\tc\u{2028}d\u{202e}\u{200b}\u{0}"),
            b"    a\\u{001b}[31mb\\u{000d}\n    \\u{0009}c\\u{2028}d\\u{202e}\\u{200b}\\u{0000}\n"
        );
        assert_eq!(written("  ", "one"), b"  one\n");
        assert_eq!(written("  ", "a\n\nb\n"), b"  a\n  \n  b\n  \n");
    }

    #[test]
    fn a_32_kib_line_prints_whole_and_escaped() {
        let mut line = "x".repeat(32 * 1024 - 1);
        line.push('\u{7}');
        let mut want = b"    ".to_vec();
        want.extend_from_slice("x".repeat(32 * 1024 - 1).as_bytes());
        want.extend_from_slice(b"\\u{0007}\n");
        assert_eq!(written("    ", &line), want);
    }

    #[test]
    fn the_entry_header_names_every_field() {
        let mut e = board_entry(
            7,
            "hobi",
            Addressee::Agents(vec!["jin".into(), "suga".into()]),
        );
        e.post.draft.kind = maknae_proto::PostKind::Question;
        e.post.task = Some(maknae_proto::TaskId([0xab; 16]));
        e.post.draft.in_reply_to = Some(maknae_proto::PostId([5; 16]));
        e.held = vec![BoardHold::Author, BoardHold::Person];
        let task = "ab".repeat(16);
        assert_eq!(
            board_entry_header(&e, Some(5)),
            format!(
                "#7  2026-11-26T01:02:03.000Z  hobi  to agents: jin, suga  question  task {task}  reply to #5  HELD (author contained)  HELD (you were contained)"
            )
        );
        assert_eq!(
            board_entry_header(&e, None),
            format!(
                "#7  2026-11-26T01:02:03.000Z  hobi  to agents: jin, suga  question  task {task}  reply to {}  HELD (author contained)  HELD (you were contained)",
                "05".repeat(16)
            )
        );
        e.held = vec![BoardHold::Person];
        assert!(board_entry_header(&e, Some(5)).ends_with("reply to #5  HELD (you were contained)"));
        e.held = vec![BoardHold::Author];
        assert!(board_entry_header(&e, Some(5)).ends_with("reply to #5  HELD (author contained)"));
        let mut plain = board_entry(9, "jin", Addressee::Board);
        assert_eq!(
            board_entry_header(&plain, None),
            "#9  2026-11-26T01:02:03.000Z  jin  to board  note"
        );
        assert_eq!(
            board_entry_header(&plain, Some(3)),
            "#9  2026-11-26T01:02:03.000Z  jin  to board  note"
        );
        plain.post.at_secs = -5;
        plain.post.draft.kind = maknae_proto::PostKind::Answer;
        assert_eq!(
            board_entry_header(&plain, None),
            "#9  1970-01-01T00:00:00.000Z  jin  to board  answer"
        );
        plain.post.draft.kind = maknae_proto::PostKind::Intent;
        assert!(board_entry_header(&plain, None).ends_with("  intent"));
    }

    #[test]
    fn a_hostile_author_or_label_is_escaped_in_the_header() {
        let mut e = board_entry(
            3,
            "ev\u{1b}[2Jil\nmaknae: x\r",
            Addressee::Agents(vec!["j\u{1b}in\r\nx".into(), "suga".into()]),
        );
        e.post.draft.attachments = vec![Attachment {
            label: "la\u{1b}]0;t\u{7}b\nc\rd".into(),
            media: Media::TextPlain,
            content: secret("c"),
        }];
        assert_eq!(
            board_entry_header(&e, None),
            "#3  2026-11-26T01:02:03.000Z  ev\\u{001b}[2Jil maknae: x   to agents: j\\u{001b}in  x, suga  note"
        );
        assert_eq!(
            board_attachment_line(&e.post.draft.attachments[0]),
            "  attachment la\\u{001b}]0;t\\u{0007}b c d  text/plain  1 bytes"
        );
    }

    #[test]
    fn the_attachment_line_names_label_media_and_size() {
        let a = |media, content: &str| Attachment {
            label: "fix.diff".into(),
            media,
            content: secret(content),
        };
        assert_eq!(
            board_attachment_line(&a(Media::TextDiff, "0123456789")),
            "  attachment fix.diff  text/x-diff  10 bytes"
        );
        assert_eq!(
            board_attachment_line(&a(Media::TextPlain, "")),
            "  attachment fix.diff  text/plain  0 bytes"
        );
        assert_eq!(
            board_attachment_line(&a(Media::TextMarkdown, "# é")),
            "  attachment fix.diff  text/markdown  4 bytes"
        );
    }

    #[test]
    fn the_list_refusals_say_read_not_manage() {
        use BoardDefect::*;
        assert_eq!(
            board_refused_line(TryAgain, BoardCommand::List),
            "the board could not be read; try again"
        );
        assert_eq!(
            board_refused_line(OutcomeUnknown, BoardCommand::List),
            "the board could not be read; try again"
        );
        assert_eq!(
            board_unknown_line(BoardCommand::List),
            "the board could not be read; try again"
        );
        assert_eq!(
            board_refused_line(Full, BoardCommand::List),
            "the kernel refused: board full"
        );
    }

    #[test]
    fn board_list_stopped_line_counts() {
        assert_eq!(
            board_list_stopped_line(64),
            "stopped after 64 requests and 64 posts; older posts remain"
        );
        assert_eq!(
            board_list_stopped_line(1),
            "stopped after 64 requests and 1 post; older posts remain"
        );
        assert_eq!(
            board_list_stopped_line(0),
            "stopped after 64 requests and 0 posts; older posts remain"
        );
    }

    #[test]
    fn each_new_notice_has_its_line() {
        let words = Words::new("j\u{1b}in");
        let said = |notice: &Notice| {
            let mut line = String::new();
            words.line(None, &Body::Notice(notice.clone()), &mut |piece| {
                line.push_str(piece)
            });
            line
        };
        let nobody = "nobody is addressed: enter @name first, or give a task number";
        for (notice, line) in [
            (Notice::ReadElsewhere(3), "#3: its report was collected elsewhere"),
            (
                Notice::InboxFailed(Failure::Unreadable),
                "could not read j\\u{001b}in's reports: the kernel's answer could not be read; try again",
            ),
            (Notice::Usage(Command::Theme), "usage: /theme [name]"),
            (
                Notice::Wearing("seoul-night"),
                "using the seoul-night palette for this session",
            ),
            (
                Notice::UnknownPalette,
                "no palette of that name; there are dark, light, contrast, seoul-night, catppuccin, gruvbox, system, mono",
            ),
            (Notice::Usage(Command::At), "usage: @name [text]"),
            (Notice::Usage(Command::Tasks), "usage: /tasks"),
            (Notice::Usage(Command::Inbox), "usage: /inbox"),
            (Notice::Usage(Command::Agents), "usage: /agents"),
            (
                Notice::Addressing,
                "addressing j\\u{001b}in: plain text is now a task for j\\u{001b}in",
            ),
            (
                Notice::NobodyAddressed(None),
                "not sent: nobody is addressed; begin with @name, or enter @name alone to address an agent",
            ),
            (
                Notice::NobodyAddressed(Some(Command::List)),
                "nobody is addressed: enter @name first",
            ),
            (Notice::NobodyAddressed(Some(Command::Add)), nobody),
            (Notice::NobodyAddressed(Some(Command::Stop)), nobody),
            (Notice::NobodyAddressed(Some(Command::Drop)), nobody),
            (
                Notice::NotAnAgent,
                "not sent: no agent of that name; /agents lists yours. To send text that begins with @, put a space before it",
            ),
            (
                Notice::ListIncomplete,
                "not sent: could not check every agent right now; try again",
            ),
            (
                Notice::Undecided,
                "not sent: the kernel could not decide whether you can task j\\u{001b}in; try again",
            ),
            (
                Notice::NoLongerListed,
                "j\\u{001b}in is no longer on your agent list; nobody is addressed",
            ),
            (Notice::NoReports, "no reports are waiting"),
            (
                Notice::NoNumberYet,
                "not done: your last request has no task number yet; try again, or give a number",
            ),
            (
                Notice::TasksNotRead,
                "not every agent's tasks have been read yet; try again",
            ),
            (
                Notice::InboxIncomplete,
                "could not check every agent for reports; enter /inbox again",
            ),
            (
                Notice::InboxReading(1),
                "1 report for you is at the kernel; if it is not here yet, it follows",
            ),
            (
                Notice::InboxReading(3),
                "3 reports for you are at the kernel; those not here yet follow as you read",
            ),
        ] {
            assert_eq!(said(&notice), line, "{notice:?}");
        }
    }

    #[test]
    fn each_session_command_written_wrongly_has_its_usage_line() {
        for (command, line) in [
            (Command::At, "usage: @name [text]"),
            (Command::Tasks, "usage: /tasks"),
            (Command::Inbox, "usage: /inbox"),
            (Command::Agents, "usage: /agents"),
        ] {
            assert_eq!(notice_line(&Notice::Usage(command)), line);
        }
    }

    #[test]
    fn each_close_reason_has_its_line() {
        assert_eq!(close_line(TaskClose::Stopped), "stopped at your request");
        assert_eq!(close_line(TaskClose::Dropped), "dropped");
        assert_eq!(close_line(TaskClose::AgentGone), "the agent was removed");
        assert_eq!(
            close_line(TaskClose::AgentLost),
            "the agent stopped responding"
        );
        assert_eq!(
            close_line(TaskClose::Withdrawn),
            "your authority to task this agent was withdrawn"
        );
        assert_eq!(
            close_line(TaskClose::ParentEnded),
            "the task that asked for it ended"
        );
        assert_eq!(
            held_line(),
            "on hold: its tasker or the agent was contained; an administrator can release it with maknae held release"
        );
    }

    #[test]
    fn every_state_has_its_word() {
        assert_eq!(state_word(TaskState::Queued), "queued");
        assert_eq!(state_word(TaskState::Working), "working");
        assert_eq!(state_word(TaskState::Held), "held");
        assert_eq!(state_word(TaskState::Reported), "reported");
        assert_eq!(state_word(TaskState::Closed), "closed");
    }

    #[test]
    fn elapsed_is_minutes_and_seconds_then_hours() {
        assert_eq!(elapsed(0), "0:00");
        assert_eq!(elapsed(42), "0:42");
        assert_eq!(elapsed(60), "1:00");
        assert_eq!(elapsed(3599), "59:59");
        assert_eq!(elapsed(3600), "1:00:00");
        assert_eq!(elapsed(3661), "1:01:01");
    }

    fn entry(agent: &str, standing: AgentStanding, waiting: u32) -> AgentEntry {
        AgentEntry {
            agent: agent.into(),
            standing,
            waiting,
            board: false,
        }
    }

    fn boarded(agent: &str, standing: AgentStanding, waiting: u32) -> AgentEntry {
        AgentEntry {
            board: true,
            ..entry(agent, standing, waiting)
        }
    }

    #[test]
    fn agent_list_lines_mark_a_board_that_is_on() {
        assert_eq!(
            agent_list_lines(
                &[
                    boarded("hobi", AgentStanding::Enrolled, 0),
                    entry("jin", AgentStanding::Enrolled, 0),
                    boarded("suga", AgentStanding::Contained, 2),
                ],
                0,
            ),
            [
                "hobi  board on",
                "jin",
                "suga  board on  (on hold: contained)  2 reports waiting",
            ]
        );
    }

    #[test]
    fn agent_list_lines_render_every_standing() {
        let lines = agent_list_lines(
            &[
                entry("hobi", AgentStanding::Enrolled, 0),
                entry("jin", AgentStanding::Enrolled, 1),
                entry("rm", AgentStanding::Removed, 3),
                entry("suga", AgentStanding::Contained, 0),
                entry("jk", AgentStanding::Withdrawn, 2),
                entry("v", AgentStanding::Undecided, 0),
            ],
            0,
        );
        assert_eq!(
            lines,
            [
                "hobi",
                "jin  1 report waiting",
                "rm  (removed)  3 reports waiting",
                "suga  (on hold: contained)",
                "jk  (you can no longer task this agent)  2 reports waiting",
                "v  (could not be checked right now)",
            ]
        );
        assert_eq!(agent_list_lines(&[], 0), [NO_AGENTS]);
        assert_eq!(
            agent_list_lines(&[entry("hobi", AgentStanding::Enrolled, 0)], 2),
            ["hobi", "the list may be incomplete; try again"]
        );
        assert_eq!(agent_list_lines(&[], 1), [LIST_INCOMPLETE]);
        assert_eq!(
            agent_list_lines(&[entry("a\u{1b}[2J", AgentStanding::Enrolled, 0)], 0),
            ["a\\u{001b}[2J"]
        );
    }

    #[test]
    fn the_refusals_name_the_agent_escaped() {
        assert_eq!(
            not_an_agent("summarize my files"),
            "maknae: summarize my files is not an agent you can task; see maknae agent list"
        );
        assert_eq!(
            undecided_agent("hobi"),
            "maknae: the kernel could not decide whether you can task hobi; try again"
        );
        assert_eq!(
            not_an_agent("x\u{202e}"),
            "maknae: x\\u{202e} is not an agent you can task; see maknae agent list"
        );
    }

    #[test]
    fn every_outcome_unknown_line_says_refused_or_unknown_and_never_resent() {
        for op in [
            Sent::Submit,
            Sent::Add(2),
            Sent::Stop(2),
            Sent::Drop(2),
            Sent::Collect,
        ] {
            let line = outcome_unknown_line(op);
            assert!(line.contains("refused or its outcome is unknown"), "{line}");
        }
        assert!(outcome_unknown_line(Sent::Stop(7)).starts_with("stopping #7 "));
        assert!(outcome_unknown_line(Sent::Drop(7)).starts_with("dropping #7 "));
        assert!(outcome_unknown_line(Sent::Add(7)).starts_with("adding to #7 "));
        assert!(outcome_unknown_line(Sent::Submit).contains("not sent again"));
    }

    #[test]
    fn the_leaving_lines_count_what_was_not_sent_or_not_taken() {
        assert_eq!(
            not_sent(1, "hobi"),
            "1 request was not sent; it was not given to hobi"
        );
        assert_eq!(
            not_sent(3, "hobi"),
            "3 requests were not sent; they were not given to hobi"
        );
        assert_eq!(
            not_taken(1),
            "1 request was refused, not sent, or of unknown outcome"
        );
        assert_eq!(
            not_taken(2),
            "2 requests were refused, not sent, or of unknown outcome"
        );
    }

    #[test]
    fn the_menu_offers_the_commands_that_match() {
        let names: Vec<_> = menu("/").into_iter().map(|m| m.name).collect();
        assert_eq!(
            names,
            [
                "/tasks", "/inbox", "/agents", "/add", "/stop", "/drop", "/status", "/list",
                "/theme", "/help", "/bye"
            ]
        );
        let names: Vec<_> = menu("/s").into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["/stop", "/status"]);
        assert!(menu("/x").is_empty());
        let help = notice_line(&Notice::Help);
        assert_eq!(help.split('\n').count(), 13);
        assert!(help.starts_with("/add "));
    }

    #[test]
    fn the_pill_names_every_standing_but_enrolled() {
        for (standing, word) in [
            (Standing::Enrolled, None),
            (Standing::Removed, Some("removed")),
            (Standing::Contained, Some("on hold")),
            (Standing::Withdrawn, Some("no longer yours to task")),
        ] {
            assert_eq!(standing_word(standing), word, "{standing:?}");
        }
    }

    #[test]
    fn over_every_agent_a_line_that_names_no_agent_names_none_of_them() {
        let words = Words::desk(&["hobi".into(), "jin".into()]);
        assert_eq!(words.agent(), "");
        let mut line = String::new();
        words.line(None, &Body::Notice(Notice::AgentRemoved), &mut |piece| {
            line.push_str(piece)
        });
        assert_eq!(line, " was removed");
        assert_eq!(Words::new("hobi").agent(), "hobi");
    }

    #[test]
    fn a_name_learned_later_is_kept_escaped_and_a_known_one_is_never_renamed() {
        let request = Body::Request { add_to: Some(4) };
        let mut words = Words::desk(&["hobi".into()]);
        words.learn(&["hobi".into(), "jin\u{1b}[2J".into()]);
        assert_eq!(
            words.to(Some(Who(1)), &request),
            Some(("jin\\u{001b}[2J", Some(4)))
        );
        words.learn(&["x".into(), "y".into(), "z\u{202e}".into()]);
        assert_eq!(words.to(Some(Who(0)), &request), Some(("hobi", Some(4))));
        assert_eq!(
            words.to(Some(Who(1)), &request),
            Some(("jin\\u{001b}[2J", Some(4)))
        );
        assert_eq!(
            words.to(Some(Who(2)), &request),
            Some(("z\\u{202e}", Some(4)))
        );
        assert_eq!(words.to(Some(Who(3)), &request), Some(("", Some(4))));
        assert_eq!(Words::new("hobi").to(Some(Who(0)), &request), None);
    }

    #[test]
    fn the_session_help_lists_the_at_forms_and_line_mode_help_is_unchanged() {
        let said = |words: &Words| {
            let mut line = String::new();
            words.line(None, &Body::Notice(Notice::Help), &mut |piece| {
                line.push_str(piece)
            });
            line
        };
        let session = said(&Words::desk(&["hobi".into()]));
        let rows: Vec<&str> = session.split('\n').collect();
        assert_eq!(
            rows[..13],
            [
                "@name <text> give name one task; the address stays",
                "@name address name: plain text is then a task for that agent",
                "/tasks your open tasks with every agent, held first",
                "/inbox read the reports that are waiting",
                "/agents the agents you can task",
                "/add [n] <text>: add to task n, or the addressed agent's newest one",
                "/stop [n | all]: stop task n, the addressed agent's newest one, or all your work",
                "/drop [n]: drop task n, or the addressed agent's newest open task",
                "/status [n]: one task in full, or every open task",
                "/list every task you have with the addressed agent",
                "/theme [name]: list the palettes, or switch to one",
                "/bye leave; tasks keep running and their reports wait",
                "/help the commands and keys",
            ]
        );
        assert_eq!(rows[13..19], KEYS);
        assert_eq!(rows[19..], ["Ctrl-R shows reports formatted or as sent"]);
        let line = said(&Words::new("hobi"));
        assert_eq!(
            line.split('\n').collect::<Vec<_>>(),
            [
                "/add [n] <text>: add to task n, or the newest one",
                "/stop [n | all]: stop task n, the newest one, or all",
                "/drop [n]: drop task n, or the newest open task",
                "/status [n]: one task in full, or every open task",
                "/list every task you have with this agent",
                "/bye leave; tasks keep running and their reports wait",
                "/help the commands and keys",
            ]
            .into_iter()
            .chain(KEYS)
            .collect::<Vec<_>>()
        );
    }

    fn sealed(server: &str, base: &str, change: Option<u64>) -> Binding {
        Binding::Git(maknae_proto::GitBinding {
            server: server.into(),
            base: base.into(),
            head: None,
            change,
        })
    }

    #[test]
    fn the_reach_echo_shows_effective_ops_and_why() {
        let summary = |ops: u16, why: Option<u8>| ReachSummary::try_from((ops, why)).unwrap();
        let bindings = [
            sealed("github.com", "o/r", Some(12)),
            sealed("github.com", "o/s", None),
            sealed("gitlab.lab.local:8443", "g/s/p", None),
            sealed("github.com", "o/t", Some(3)),
            sealed("github.com", "o/u", None),
        ];
        let reach = [
            summary(0b00011 | 0b01000 << 5, None),
            summary(0, Some(1)),
            summary(0, Some(3)),
            summary(0b10101, Some(0)),
            summary(0, Some(2)),
        ];
        assert_eq!(
            echo_lines(&bindings, &reach, &[]),
            [
                "bound: github.com/o/r change 12; reach: read, review; head: push",
                "bound: github.com/o/s; reach: none (the agent's credential does not cover it)",
                "bound: gitlab.lab.local:8443/g/s/p; reach: none (this forge has no reach check)",
                "bound: github.com/o/t change 3; reach: read, write issues, merge (the change's head repository is gone)",
                "bound: github.com/o/u; reach: none (no forge credential observed it)",
            ]
        );
        assert_eq!(
            echo_lines(&bindings[..1], &[], &[]),
            ["bound: github.com/o/r change 12"]
        );
    }

    #[test]
    fn echo_lines_name_each_sealed_binding_and_each_unbound_reason() {
        let git = |base: &str, change| maknae_client::Repo {
            server: untrusted("github.com"),
            base: untrusted(base),
            change,
        };
        let not = |subject, reason| Unbound { subject, reason };
        let lines = echo_lines(
            &[
                sealed("github.com", "o/r", Some(12)),
                sealed("gitlab.lab.local:8443", "g/s/p", None),
            ],
            &[],
            &[
                not(
                    Subject::Host(untrusted("evil.example")),
                    Reason::UnknownServer,
                ),
                not(Subject::Host(untrusted("github.com")), Reason::NotHttps),
                not(
                    Subject::Written(untrusted("o/r#5")),
                    Reason::AmbiguousShorthand,
                ),
                not(
                    Subject::Host(untrusted("ghe.example")),
                    Reason::AmbiguousForge,
                ),
                not(Subject::Ref(git("o/r", Some(9))), Reason::OverTheBound),
                not(Subject::Ref(git("o/s", None)), Reason::NotInParent),
                not(Subject::Host(untrusted("github.com")), Reason::NoForgeList),
                not(
                    Subject::Host(untrusted("gitlab.lab.local:8443")),
                    Reason::AmbiguousGitlabPath,
                ),
                not(
                    Subject::Host(untrusted("a\u{1b}[2Jb")),
                    Reason::UnknownServer,
                ),
                not(Subject::More(9960), Reason::NotListed),
            ],
        );
        assert_eq!(
            lines,
            [
                "bound: github.com/o/r change 12",
                "bound: gitlab.lab.local:8443/g/s/p",
                "not bound: evil.example: unknown server",
                "not bound: github.com: not https",
                "not bound: o/r#5: ambiguous shorthand: more than one forge is known",
                "not bound: ghe.example: ambiguous forge: the host matches more than one forge",
                "not bound: github.com/o/r change 9: over the bound of 8 bindings or 976 bytes",
                "not bound: github.com/o/s: not in the parent task",
                "not bound: github.com: no forge list",
                "not bound: gitlab.lab.local:8443: ambiguous GitLab path",
                "not bound: a\\u{001b}[2Jb: unknown server",
                "not bound: 9960 more candidates: notes past the first 32 are not listed",
            ]
        );
        assert!(echo_lines(&[], &[], &[]).is_empty());
        assert_eq!(
            echo_lines(&[sealed("x\u{202e}", "o/r", None)], &[], &[]),
            ["bound: x\\u{202e}/o/r"]
        );
    }

    #[test]
    fn an_unbound_written_candidate_is_named_with_its_reason() {
        let unbound = [Unbound {
            subject: Subject::Written(untrusted("o/r0#5")),
            reason: Reason::NoForgeList,
        }];
        let lines = echo_lines(&[], &[], &unbound);
        assert_eq!(lines[0], "not bound: o/r0#5: no forge list");
        assert_eq!(unbound_line(&unbound[0]), lines[0]);
    }

    #[test]
    fn a_notice_that_needs_the_person_warns() {
        use maknae_client::TaskDetail;
        let repo = Repo {
            server: untrusted("github.com"),
            base: untrusted("o/r"),
            change: None,
        };
        let line = TaskLine {
            number: 1,
            state: Some(TaskState::Working),
            elapsed_secs: 0,
            running: true,
        };
        let detail = TaskDetail {
            state: TaskState::Working,
            close: None,
            elapsed_secs: 0,
            actions: 0,
            bound: vec![],
        };
        let state = |state| Notice::State { task: 1, state };
        for (notice, want) in [
            (Notice::Submitted(1), false),
            (Notice::StartedBeside(1), false),
            (Notice::Added(1), false),
            (Notice::Stopped(1), false),
            (Notice::Dropped(1), false),
            (
                Notice::StoppedAll {
                    stopped: 1,
                    dropped: 0,
                    aborted: 0,
                },
                false,
            ),
            (Notice::StopAllApplied(true), false),
            (Notice::StopAllApplied(false), true),
            (Notice::Bound { repo, reach: None }, false),
            (
                Notice::NotBound(Unbound {
                    subject: Subject::More(1),
                    reason: Reason::NotListed,
                }),
                true,
            ),
            (
                Notice::Status {
                    task: line,
                    at_ms: 0,
                },
                false,
            ),
            (Notice::Detail(1, None), false),
            (Notice::Detail(1, Some(detail)), false),
            (
                Notice::Listed {
                    task: 1,
                    state: TaskState::Held,
                    close: None,
                },
                false,
            ),
            (Notice::NoTasks, false),
            (Notice::NoOpenTasks, false),
            (state(TaskState::Queued), false),
            (state(TaskState::Working), false),
            (state(TaskState::Held), true),
            (state(TaskState::Reported), false),
            (state(TaskState::Closed), false),
            (Notice::Held(1), true),
            (Notice::NoSuchTask(1), false),
            (Notice::NoOpenTask(Steer::Stop), false),
            (Notice::Withdrawn, true),
            (Notice::AgentRemoved, true),
            (Notice::AgentContained, true),
            (Notice::ConversationFull, true),
            (Notice::SignedOutNotSent, true),
            (Notice::OutcomeUnknown(Sent::Submit), true),
            (
                Notice::NotSent {
                    sent: Sent::Submit,
                    cause: Cause::Unreachable,
                },
                true,
            ),
            (Notice::Refused, true),
            (Notice::ReadFailed(Failure::Unreadable), true),
            (Notice::InboxFailed(Failure::Unreadable), true),
            (Notice::ReadElsewhere(3), false),
            (Notice::Addressing, false),
            (Notice::NobodyAddressed(None), true),
            (Notice::NobodyAddressed(Some(Command::List)), false),
            (Notice::NobodyAddressed(Some(Command::Stop)), false),
            (Notice::NotAnAgent, true),
            (Notice::ListIncomplete, true),
            (Notice::Undecided, true),
            (Notice::NoLongerListed, true),
            (Notice::NoReports, false),
            (Notice::NoNumberYet, true),
            (Notice::TasksNotRead, true),
            (Notice::InboxIncomplete, true),
            (Notice::InboxReading(2), false),
            (Notice::Unanswered(1), true),
            (Notice::UnexpectedAnswer, true),
            (Notice::BoardUnseen(BoardUnseen::Exact(1)), false),
            (Notice::SignedOut, true),
            (Notice::MoreNotShown, false),
            (Notice::Help, false),
            (Notice::UnknownCommand, false),
            (Notice::Usage(Command::Help), false),
        ] {
            assert_eq!(warns(&notice), want, "{notice:?}");
        }
    }

    #[test]
    fn every_notice_has_the_sentence_it_had() {
        use maknae_client::TaskDetail;
        let words = Words::new("h\u{1b}obi");
        let said = |notice: Notice| {
            let mut line = String::new();
            words.line(None, &Body::Notice(notice), &mut |piece| {
                line.push_str(piece)
            });
            line
        };
        let repo = |server: &str, base: &str, change| Repo {
            server: untrusted(server),
            base: untrusted(base),
            change,
        };
        let summary = |ops: u16, why: Option<u8>| ReachSummary::try_from((ops, why)).unwrap();
        let line = |number, state, elapsed_secs, running| TaskLine {
            number,
            state,
            elapsed_secs,
            running,
        };
        let detail = |state, close, elapsed_secs, actions, bound| {
            Some(TaskDetail {
                state,
                close,
                elapsed_secs,
                actions,
                bound,
            })
        };
        let unbound = |subject, reason| Notice::NotBound(Unbound { subject, reason });
        let listed = |state, close| Notice::Listed {
            task: 1,
            state,
            close,
        };
        let refused_or = "was refused or its outcome is unknown";
        let rows: Vec<(Notice, String)> = vec![
            (Notice::Submitted(1), "#1 submitted".into()),
            (
                Notice::StartedBeside(2),
                "started a new task #2 (use /add <n> to add to a running one)".into(),
            ),
            (Notice::Added(1), "added to #1".into()),
            (Notice::Stopped(1), "stopped #1".into()),
            (Notice::Dropped(2), "dropped #2".into()),
            (
                Notice::StoppedAll { stopped: 0, dropped: 0, aborted: 0 },
                "stopped all of your work: 0 working tasks stopped, 0 queued tasks dropped, 0 submissions withdrawn".into(),
            ),
            (
                Notice::StoppedAll { stopped: 1, dropped: 1, aborted: 1 },
                "stopped all of your work: 1 working task stopped, 1 queued task dropped, 1 submission withdrawn".into(),
            ),
            (
                Notice::StoppedAll { stopped: 2, dropped: 3, aborted: 4 },
                "stopped all of your work: 2 working tasks stopped, 3 queued tasks dropped, 4 submissions withdrawn".into(),
            ),
            (
                Notice::StopAllApplied(true),
                "every connected component confirmed the stop".into(),
            ),
            (
                Notice::StopAllApplied(false),
                "some connected components have not yet confirmed the stop; the kernel keeps sending it until they do".into(),
            ),
            (
                Notice::Bound {
                    repo: repo("github.com", "o/r", Some(12)),
                    reach: Some(summary(0b00011 | 0b01000 << 5, None)),
                },
                "bound: github.com/o/r change 12; reach: read, review; head: push".into(),
            ),
            (
                Notice::Bound {
                    repo: repo("x\u{202e}\t", "o/\u{1b}s", None),
                    reach: Some(summary(0, Some(1))),
                },
                "bound: x\\u{202e}\\u{0009}/o/\\u{001b}s; reach: none (the agent's credential does not cover it)".into(),
            ),
            (
                Notice::Bound {
                    repo: repo("gitlab.lab.local:8443", "g/s/p", None),
                    reach: Some(summary(0, Some(3))),
                },
                "bound: gitlab.lab.local:8443/g/s/p; reach: none (this forge has no reach check)".into(),
            ),
            (
                Notice::Bound {
                    repo: repo("github.com", "o/t", Some(3)),
                    reach: Some(summary(0b10101, Some(0))),
                },
                "bound: github.com/o/t change 3; reach: read, write issues, merge (the change's head repository is gone)".into(),
            ),
            (
                Notice::Bound {
                    repo: repo("github.com", "o/u", None),
                    reach: Some(summary(0, Some(2))),
                },
                "bound: github.com/o/u; reach: none (no forge credential observed it)".into(),
            ),
            (
                Notice::Bound {
                    repo: repo("github.com", "o/u", None),
                    reach: None,
                },
                "bound: github.com/o/u".into(),
            ),
            (
                unbound(Subject::Host(untrusted("evil.example")), Reason::UnknownServer),
                "not bound: evil.example: unknown server".into(),
            ),
            (
                unbound(Subject::Host(untrusted("github.com")), Reason::NotHttps),
                "not bound: github.com: not https".into(),
            ),
            (
                unbound(Subject::Written(untrusted("o/r#5\t\n")), Reason::AmbiguousShorthand),
                "not bound: o/r#5\\u{0009}\n: ambiguous shorthand: more than one forge is known".into(),
            ),
            (
                unbound(Subject::Host(untrusted("ghe.example")), Reason::AmbiguousForge),
                "not bound: ghe.example: ambiguous forge: the host matches more than one forge".into(),
            ),
            (
                unbound(Subject::Ref(repo("github.com", "o/r", Some(9))), Reason::OverTheBound),
                "not bound: github.com/o/r change 9: over the bound of 8 bindings or 976 bytes".into(),
            ),
            (
                unbound(Subject::Ref(repo("github.com", "o/s", None)), Reason::NotInParent),
                "not bound: github.com/o/s: not in the parent task".into(),
            ),
            (
                unbound(Subject::Host(untrusted("github.com")), Reason::NoForgeList),
                "not bound: github.com: no forge list".into(),
            ),
            (
                unbound(Subject::Host(untrusted("gitlab:8443")), Reason::AmbiguousGitlabPath),
                "not bound: gitlab:8443: ambiguous GitLab path".into(),
            ),
            (
                unbound(Subject::More(9960), Reason::NotListed),
                "not bound: 9960 more candidates: notes past the first 32 are not listed".into(),
            ),
            (
                unbound(Subject::More(1), Reason::NotListed),
                "not bound: 1 more candidates: notes past the first 32 are not listed".into(),
            ),
            (
                Notice::Status {
                    task: line(1, Some(TaskState::Queued), 65, true),
                    at_ms: 0,
                },
                "⠋ #1 queued 1:05".into(),
            ),
            (
                Notice::Status {
                    task: line(1, Some(TaskState::Working), 3725, true),
                    at_ms: 2 * SPIN_MS,
                },
                "⠹ #1 working 1:02:05".into(),
            ),
            (
                Notice::Status {
                    task: line(3, None, 0, false),
                    at_ms: 2 * SPIN_MS,
                },
                "· #3  0:00".into(),
            ),
            (Notice::Detail(1, None), "#1".into()),
            (
                Notice::Detail(1, detail(TaskState::Working, None, 65, 1, vec![])),
                "#1 working · 1:05 elapsed · 1 action".into(),
            ),
            (
                Notice::Detail(
                    1,
                    detail(
                        TaskState::Closed,
                        Some(TaskClose::Stopped),
                        3725,
                        3,
                        vec![
                            repo("github.com", "o/r", Some(12)),
                            repo("x\u{202e}\t", "o/\u{1b}s", None),
                        ],
                    ),
                ),
                "#1 closed: stopped at your request · 1:02:05 elapsed · 3 actions · bound: github.com/o/r change 12, x\\u{202e}\\u{0009}/o/\\u{001b}s".into(),
            ),
            (
                Notice::Detail(
                    2,
                    detail(
                        TaskState::Reported,
                        None,
                        0,
                        0,
                        vec![repo("github.com", "o/r", Some(12))],
                    ),
                ),
                "#2 reported · 0:00 elapsed · 0 actions · bound: github.com/o/r change 12".into(),
            ),
            (listed(TaskState::Queued, None), "#1 queued".into()),
            (listed(TaskState::Working, None), "#1 working".into()),
            (listed(TaskState::Held, None), "#1 held".into()),
            (listed(TaskState::Reported, None), "#1 reported".into()),
            (listed(TaskState::Closed, None), "#1 closed".into()),
            (
                listed(TaskState::Closed, Some(TaskClose::Stopped)),
                "#1 closed: stopped at your request".into(),
            ),
            (
                listed(TaskState::Closed, Some(TaskClose::Dropped)),
                "#1 closed: dropped".into(),
            ),
            (
                listed(TaskState::Closed, Some(TaskClose::AgentGone)),
                "#1 closed: the agent was removed".into(),
            ),
            (
                listed(TaskState::Closed, Some(TaskClose::AgentLost)),
                "#1 closed: the agent stopped responding".into(),
            ),
            (
                listed(TaskState::Closed, Some(TaskClose::Withdrawn)),
                "#1 closed: your authority to task this agent was withdrawn".into(),
            ),
            (
                listed(TaskState::Closed, Some(TaskClose::ParentEnded)),
                "#1 closed: the task that asked for it ended".into(),
            ),
            (Notice::NoTasks, "you have no tasks with h\\u{001b}obi".into()),
            (Notice::NoOpenTasks, "no open tasks".into()),
            (
                Notice::State { task: 2, state: TaskState::Working },
                "#2 working".into(),
            ),
            (
                Notice::Held(1),
                "#1 on hold: its tasker or the agent was contained; an administrator can release it with maknae held release".into(),
            ),
            (Notice::NoSuchTask(9), "there is no task #9".into()),
            (Notice::NoOpenTask(Steer::Add), "there is no open task to add to".into()),
            (Notice::NoOpenTask(Steer::Stop), "there is no open task to stop".into()),
            (Notice::NoOpenTask(Steer::Drop), "there is no open task to drop".into()),
            (Notice::Withdrawn, "you can no longer task h\\u{001b}obi".into()),
            (Notice::AgentRemoved, "h\\u{001b}obi was removed".into()),
            (
                Notice::AgentContained,
                "h\\u{001b}obi is on hold because it was contained".into(),
            ),
            (
                Notice::ConversationFull,
                "unread reports fill the conversation: scroll down to read them, then send this again".into(),
            ),
            (Notice::SignedOutNotSent, "not sent: your Vault login expired".into()),
            (
                Notice::OutcomeUnknown(Sent::Submit),
                format!("your request {refused_or}; it was not sent again, and the kernel is asked what it holds"),
            ),
            (
                Notice::OutcomeUnknown(Sent::Add(2)),
                format!("adding to #2 {refused_or}; it was not sent again, and your tasks are read again"),
            ),
            (
                Notice::OutcomeUnknown(Sent::Stop(2)),
                format!("stopping #2 {refused_or}; your tasks are read again"),
            ),
            (
                Notice::OutcomeUnknown(Sent::Drop(2)),
                format!("dropping #2 {refused_or}; your tasks are read again"),
            ),
            (
                Notice::OutcomeUnknown(Sent::StopAll),
                format!("stopping all of your work {refused_or}; your tasks are read again"),
            ),
            (
                Notice::OutcomeUnknown(Sent::Collect),
                format!("collecting reports {refused_or}; reports already shown may be shown again"),
            ),
            (
                Notice::NotSent { sent: Sent::Submit, cause: Cause::Unreachable },
                "the kernel could not be reached; your request was not sent".into(),
            ),
            (
                Notice::NotSent { sent: Sent::Add(1), cause: Cause::Unreachable },
                "the kernel could not be reached; nothing was sent".into(),
            ),
            (
                Notice::NotSent { sent: Sent::Stop(1), cause: Cause::Unreachable },
                "the kernel could not be reached; nothing was sent".into(),
            ),
            (
                Notice::NotSent { sent: Sent::Drop(1), cause: Cause::Clock },
                "the system clock reads before 1970; nothing was sent".into(),
            ),
            (
                Notice::NotSent { sent: Sent::StopAll, cause: Cause::Other(untrusted("why\tnot")) },
                "why\\u{0009}not; nothing was sent".into(),
            ),
            (
                Notice::NotSent { sent: Sent::Collect, cause: Cause::Unreachable },
                "the kernel could not be reached; nothing was sent".into(),
            ),
            (Notice::Refused, "the kernel refused it".into()),
            (
                Notice::ReadFailed(Failure::Refused { outcome_unknown: false }),
                "the kernel refused it".into(),
            ),
            (
                Notice::ReadFailed(Failure::Unreachable { maybe_sent: false }),
                "the kernel could not be reached; try again".into(),
            ),
            (
                Notice::ReadFailed(Failure::Unreadable),
                "the kernel's answer could not be read; try again".into(),
            ),
            (
                Notice::ReadFailed(Failure::Clock),
                "the system clock reads before 1970; set the clock, then try again".into(),
            ),
            (
                Notice::ReadFailed(Failure::NotSent(untrusted("why\tnot"))),
                "why\\u{0009}not".into(),
            ),
            (Notice::ReadElsewhere(3), "#3: its report was collected elsewhere".into()),
            (
                Notice::InboxFailed(Failure::Unreachable { maybe_sent: false }),
                "could not read h\\u{001b}obi's reports: the kernel could not be reached; try again".into(),
            ),
            (
                Notice::InboxFailed(Failure::NotSent(untrusted("why\tnot"))),
                "could not read h\\u{001b}obi's reports: why\\u{0009}not".into(),
            ),
            (
                Notice::Unanswered(1),
                "1 request is not yet sent or answered: /bye or Ctrl-D again leaves without it".into(),
            ),
            (
                Notice::Unanswered(7),
                "7 requests are not yet sent or answered: /bye or Ctrl-D again leaves without them".into(),
            ),
            (
                Notice::UnexpectedAnswer,
                "the kernel answered with something other than what was asked".into(),
            ),
            (
                Notice::BoardUnseen(BoardUnseen::Exact(1)),
                "board: 1 unseen post; run maknae board --new".into(),
            ),
            (
                Notice::BoardUnseen(BoardUnseen::Exact(3)),
                "board: 3 unseen posts; run maknae board --new".into(),
            ),
            (
                Notice::BoardUnseen(BoardUnseen::Over),
                "board: 32+ unseen posts; run maknae board --new".into(),
            ),
            (Notice::SignedOut, "your Vault login expired: run `maknae login`".into()),
            (Notice::MoreNotShown, "more notices were not shown".into()),
            (
                Notice::Help,
                [
                    "/add [n] <text>: add to task n, or the newest one",
                    "/stop [n | all]: stop task n, the newest one, or all",
                    "/drop [n]: drop task n, or the newest open task",
                    "/status [n]: one task in full, or every open task",
                    "/list every task you have with this agent",
                    "/bye leave; tasks keep running and their reports wait",
                    "/help the commands and keys",
                    "Enter sends; Ctrl-J starts a new line; plain text starts a new task",
                    "Up/Down and the wheel scroll a line, PgUp/PgDn a page, Home/End the top and bottom",
                    "Ctrl-A/E start and end, Ctrl-B/F and Alt-B/F move, Ctrl-U/K/W kill",
                    "Ctrl-P/Ctrl-N recall this session's earlier requests",
                    "Ctrl-C clears the line; twice on an empty line leaves",
                    "Ctrl-D on an empty line leaves; Ctrl-Z suspends",
                ]
                .join("\n"),
            ),
            (Notice::UnknownCommand, "unknown command; /help lists them".into()),
            (Notice::Usage(Command::Add), "usage: /add [n] <text>".into()),
            (Notice::Usage(Command::Stop), "usage: /stop [n | all]".into()),
            (Notice::Usage(Command::Drop), "usage: /drop [n]".into()),
            (Notice::Usage(Command::Status), "usage: /status [n]".into()),
            (Notice::Usage(Command::List), "usage: /list".into()),
            (Notice::Usage(Command::Bye), "usage: /bye".into()),
            (Notice::Usage(Command::Help), "usage: /help".into()),
        ];
        for (notice, expected) in rows {
            assert_eq!(said(notice.clone()), expected, "{notice:?}");
        }
    }

    #[test]
    fn a_report_is_headed_by_its_agent_and_number_and_a_close_by_the_kernels_field() {
        let words = Words::new("ho\u{1b}bi");
        let line = |body: Body| {
            let mut line = String::new();
            words.line(None, &body, &mut |piece| line.push_str(piece));
            line
        };
        assert_eq!(
            line(Body::Report {
                task: 3,
                away: false
            }),
            "ho\\u{001b}bi #3\n"
        );
        assert_eq!(
            line(Body::Report {
                task: 3,
                away: true
            }),
            "ho\\u{001b}bi #3 · while you were away\n"
        );
        assert_eq!(
            line(Body::Closed {
                task: 4,
                away: false,
                close: TaskClose::Dropped
            }),
            "ho\\u{001b}bi #4\ndropped"
        );
        assert_eq!(
            line(Body::Closed {
                task: 4,
                away: true,
                close: TaskClose::Withdrawn
            }),
            "ho\\u{001b}bi #4 · while you were away\nyour authority to task this agent was withdrawn"
        );
        assert_eq!(line(Body::Request { add_to: Some(4) }), "");
        assert_eq!(line(Body::Note), "");
    }

    #[test]
    fn every_header_state_has_its_runbook_words() {
        for (state, words) in [
            (HeaderState::LoginEnded, "login expired"),
            (HeaderState::Unreachable, "kernel unreachable, retrying"),
            (
                HeaderState::Unreadable,
                "kernel answer unreadable, retrying",
            ),
            (
                HeaderState::Clock,
                "the system clock reads before 1970; set the clock",
            ),
            (HeaderState::Connecting, "connecting"),
            (HeaderState::Connected, "connected"),
        ] {
            assert_eq!(header_state(state), words, "{state:?}");
        }
    }
}
