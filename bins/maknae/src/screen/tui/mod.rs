//! The session screen drawn by Ratatui (#886): a backend that encodes into one
//! bounded, zeroizing frame, the one measure of text, the placing of a row of
//! escaped text by it, the colour and glyph table, and the view that draws the
//! session's regions.
pub(crate) mod encode;
pub(crate) mod measure;
pub(crate) mod place;
pub(crate) mod screen;
pub(crate) mod theme;
pub(crate) mod view;

/// The largest window the screen lays out; a larger one is drawn at this size.
pub(crate) const MAX_ROWS: u16 = 512;
pub(crate) const MAX_COLS: u16 = 1024;
/// A row's byte budget is its columns times this.
pub(crate) const CELL_BYTES: usize = 16;

/// Written in each column of a symbol or cluster that cannot be shown.
pub(crate) const REPLACEMENT: &str = "\u{fffd}";
