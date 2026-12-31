#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod book;
mod command;
mod desk;
mod fixed;
mod notice;
mod store;
mod text;
mod unbound;

pub use book::{
    Action, Answer, Book, Entered, Failure, Link, Op, Standing, COLLECT_IDLE_MS, COLLECT_OPEN_MS,
    POLL_EVERY_MS, SWEEP_PAGES, UNSAID_CAP,
};
pub use command::{parse_desk, Parsed, Typed};
pub use desk::{
    AgentRow, Aim, Call, Counts, Desk, TaskRow, Went, AGENTS_MAX, POLL_GAP_MS, ROSTER_EVERY_MS,
    ROSTER_RETRY_MS,
};
pub use fixed::{alloc_of, joined, Alloc, FixedText, Full};
pub use notice::{Cause, Command, Notice, Sent, Steer, TaskDetail, TaskLine};
pub use store::{
    conversation_cap, Body, Conversation, EntryId, Who, BLOCK_BYTES, CAP_FACTOR, NOTICE_BYTES,
};
pub use text::{Escaper, Flow, Untrusted};
pub use unbound::{Reason, Repo, Subject, Unbound};
