//! The agent session's pure core (#630): the task book, its notices and the
//! command parser, with the session and the words the terminal shows. The
//! `maknae` binary supplies the tasker client and the terminal.
pub mod book;
#[cfg(test)]
mod book_tests;
pub mod commands;
pub mod notice;
pub mod session;
pub mod text;
