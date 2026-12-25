//! What each field of a disclosed view may show (#290).

/// One field's disclosure decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The value ships in the clear.
    Disclose,
    /// The value is withheld; the key still appears.
    Mask,
    /// The key does not appear at all: its existence is the disclosure.
    Omit,
    /// The value ships because the view is returned whole.
    Always,
}

/// A field, by its key, and its decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Leaf(&'static str, Decision),
    /// A sequence: the decision holds for the sequence and for each element.
    Each(&'static str, Decision),
    /// A field whose type has its own table.
    Nested(&'static str, Decision, &'static [Field]),
}

/// A type whose every field carries a [`Decision`].
///
/// Each implementation's table opens with a pattern over `Self` that names every field and states
/// its type, so adding or retyping a field fails to compile at that table.
pub trait Disclose {
    const FIELDS: &'static [Field];
}
