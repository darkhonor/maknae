//! The session screen drawn by Ratatui (#886): a backend that encodes into one
//! bounded, zeroizing frame, and the placing of a row of escaped text.
pub(crate) mod encode;
pub(crate) mod place;
pub(crate) mod screen;

/// Written in each column of a symbol or cluster that cannot be shown.
pub(crate) const REPLACEMENT: &str = "\u{fffd}";
