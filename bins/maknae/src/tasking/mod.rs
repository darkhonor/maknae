//! The agent session's pure core (#630): the task book, the command parser and
//! the session's fixed text. The `maknae` binary supplies the tasker client
//! and the terminal.
pub mod book;
#[cfg(test)]
mod book_tests;
pub mod commands;
pub mod notice;
pub mod session;
pub mod text;
