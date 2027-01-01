use super::book::Failure;
use crate::{Repo, Subject, Unbound, Untrusted};
use alloc::vec::Vec;
use maknae_proto::{BoardUnseen, ReachSummary, TaskClose, TaskState};

/// A request whose answer never said whether it took effect.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sent {
    Submit,
    Add(u32),
    Stop(u32),
    Drop(u32),
    StopAll,
    Collect,
}

/// What a command with no task number found no open task for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Steer {
    Add,
    Stop,
    Drop,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command {
    Add,
    Stop,
    Drop,
    Status,
    List,
    Bye,
    Help,
    At,
    Tasks,
    Inbox,
    Agents,
    Theme,
}

/// Why a request was not sent.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Cause {
    Unreachable,
    Clock,
    /// The connection's own reason.
    Other(Untrusted),
}

/// A shown task as it stood when the session last read the clock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TaskLine {
    pub number: u32,
    pub state: Option<TaskState>,
    pub elapsed_secs: u64,
    pub running: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TaskDetail {
    pub state: TaskState,
    pub close: Option<TaskClose>,
    pub elapsed_secs: u64,
    pub actions: u32,
    pub bound: Vec<Repo>,
}

/// What the session tells the person, as facts for a front end to word.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Notice {
    Submitted(u32),
    /// Submitted while another task was open.
    StartedBeside(u32),
    Added(u32),
    Stopped(u32),
    Dropped(u32),
    StoppedAll {
        stopped: u32,
        dropped: u32,
        aborted: u32,
    },
    /// Whether every connected component confirmed the stop of all work.
    StopAllApplied(bool),
    Bound {
        repo: Repo,
        reach: Option<ReachSummary>,
    },
    NotBound(Unbound),
    /// `at_ms` is the session clock when it was said.
    Status {
        task: TaskLine,
        at_ms: u64,
    },
    /// One task in full; `None` when the session knows only its number.
    Detail(u32, Option<TaskDetail>),
    Listed {
        task: u32,
        state: TaskState,
        close: Option<TaskClose>,
    },
    NoTasks,
    NoOpenTasks,
    /// Some listed agent's tasks have not been read, so not every open task is known.
    TasksNotRead,
    /// A task's state changed, for a front end with no standing task list.
    State {
        task: u32,
        state: TaskState,
    },
    Held(u32),
    NoSuchTask(u32),
    NoOpenTask(Steer),
    /// Not done: a command with no number while the last request has no task number yet.
    NoNumberYet,
    Withdrawn,
    AgentRemoved,
    AgentContained,
    ConversationFull,
    SignedOutNotSent,
    OutcomeUnknown(Sent),
    NotSent {
        sent: Sent,
        cause: Cause,
    },
    Refused,
    ReadFailed(Failure),
    /// A session task's report is gone from the kernel, read by another session.
    ReadElsewhere(u32),
    /// The agent's waiting reports could not be read.
    InboxFailed(Failure),
    /// The session wears this palette now.
    Wearing(&'static str),
    UnknownPalette,
    /// The entry's agent is addressed now.
    Addressing,
    /// Not sent: nobody is addressed. `None` for plain text, else the command that needed an agent.
    NobodyAddressed(Option<Command>),
    /// Not sent: no listed agent has the name typed.
    NotAnAgent,
    /// Not sent: the name is not on an agent list that may be incomplete.
    ListIncomplete,
    /// Not sent: the kernel could not decide whether the person may task the entry's agent.
    Undecided,
    /// The entry's agent left the agent list, and the address with it.
    NoLongerListed,
    NoReports,
    /// Not every agent could be checked for reports.
    InboxIncomplete,
    /// The reports the agent list gave the listed agents, which `/inbox` reads.
    InboxReading(u32),
    Unanswered(u32),
    UnexpectedAnswer,
    BoardUnseen(BoardUnseen),
    SignedOut,
    MoreNotShown,
    Help,
    UnknownCommand,
    Usage(Command),
}

impl Notice {
    /// The bytes of untrusted text the notice carries.
    pub(crate) fn untrusted_len(&self) -> usize {
        let repo = |r: &Repo| r.server.len() + r.base.len();
        match self {
            Notice::Bound { repo: r, .. } => repo(r),
            Notice::NotBound(Unbound { subject, .. }) => match subject {
                Subject::Host(text) | Subject::Written(text) => text.len(),
                Subject::Ref(r) => repo(r),
                Subject::More(_) => 0,
            },
            Notice::Detail(_, Some(detail)) => detail.bound.iter().map(repo).sum(),
            Notice::NotSent {
                cause: Cause::Other(why),
                ..
            }
            | Notice::ReadFailed(Failure::NotSent(why))
            | Notice::InboxFailed(Failure::NotSent(why)) => why.len(),
            Notice::Submitted(_)
            | Notice::StartedBeside(_)
            | Notice::Added(_)
            | Notice::Stopped(_)
            | Notice::Dropped(_)
            | Notice::StoppedAll { .. }
            | Notice::StopAllApplied(_)
            | Notice::Status { .. }
            | Notice::Detail(_, None)
            | Notice::Listed { .. }
            | Notice::NoTasks
            | Notice::NoOpenTasks
            | Notice::State { .. }
            | Notice::Held(_)
            | Notice::NoSuchTask(_)
            | Notice::NoOpenTask(_)
            | Notice::NoNumberYet
            | Notice::TasksNotRead
            | Notice::Withdrawn
            | Notice::AgentRemoved
            | Notice::AgentContained
            | Notice::ConversationFull
            | Notice::SignedOutNotSent
            | Notice::OutcomeUnknown(_)
            | Notice::NotSent { .. }
            | Notice::Refused
            | Notice::ReadFailed(_)
            | Notice::ReadElsewhere(_)
            | Notice::InboxFailed(_)
            | Notice::Wearing(_)
            | Notice::UnknownPalette
            | Notice::Addressing
            | Notice::NobodyAddressed(_)
            | Notice::NotAnAgent
            | Notice::ListIncomplete
            | Notice::Undecided
            | Notice::NoLongerListed
            | Notice::NoReports
            | Notice::InboxIncomplete
            | Notice::InboxReading(_)
            | Notice::Unanswered(_)
            | Notice::UnexpectedAnswer
            | Notice::BoardUnseen(_)
            | Notice::SignedOut
            | Notice::MoreNotShown
            | Notice::Help
            | Notice::UnknownCommand
            | Notice::Usage(_) => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reason;

    #[test]
    fn a_notice_counts_the_bytes_of_each_untrusted_part() {
        let text = |n: usize| Untrusted::from("x".repeat(n).as_str());
        let repo = |server, base| Repo {
            server: text(server),
            base: text(base),
            change: Some(7),
        };
        let unbound = |subject| {
            Notice::NotBound(Unbound {
                subject,
                reason: Reason::NotListed,
            })
        };
        let detail = |bound| TaskDetail {
            state: TaskState::Working,
            close: None,
            elapsed_secs: 0,
            actions: 0,
            bound,
        };
        let rows = [
            (
                Notice::Bound {
                    repo: repo(2, 3),
                    reach: None,
                },
                5,
            ),
            (unbound(Subject::Host(text(4))), 4),
            (unbound(Subject::Written(text(6))), 6),
            (unbound(Subject::Ref(repo(1, 8))), 9),
            (unbound(Subject::More(500)), 0),
            (
                Notice::Detail(1, Some(detail(vec![repo(1, 2), repo(3, 4)]))),
                10,
            ),
            (Notice::Detail(1, None), 0),
            (
                Notice::NotSent {
                    sent: Sent::Submit,
                    cause: Cause::Other(text(11)),
                },
                11,
            ),
            (
                Notice::NotSent {
                    sent: Sent::Submit,
                    cause: Cause::Unreachable,
                },
                0,
            ),
            (Notice::ReadFailed(Failure::NotSent(text(12))), 12),
            (Notice::ReadFailed(Failure::Unreadable), 0),
            (Notice::Submitted(3), 0),
            (Notice::InboxFailed(Failure::NotSent(text(13))), 13),
            (Notice::InboxFailed(Failure::Clock), 0),
            (Notice::ReadElsewhere(3), 0),
        ];
        for (notice, len) in rows {
            assert_eq!(notice.untrusted_len(), len, "{notice:?}");
        }
    }
}
