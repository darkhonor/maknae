//! The terminal's side of `maknae-client` (#630, ADR-0042): the session through
//! which the terminal reaches the core's task book, and the words it shows.
#[cfg(test)]
mod book_tests;
pub mod desk;
pub mod session;
#[cfg(test)]
pub(crate) mod testing;
pub mod text;
