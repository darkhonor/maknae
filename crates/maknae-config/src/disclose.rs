//! What `admin.config.show` may show of each configuration field (#290).

/// How `admin.config.show` renders one configuration field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The value is rendered.
    Disclose,
    /// The key is rendered with `<value set>`, as it is for any path no row discloses or omits.
    Mask,
    /// The key, and every path beneath it, is left out.
    Omit,
}

/// A configuration field, by its key, and its decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Leaf(&'static str, Decision),
    /// A sequence: the decision is recorded for the sequence path and for its `[]` element path.
    Each(&'static str, Decision),
    /// A field whose type has its own table, read beneath this key.
    Nested(&'static str, Decision, &'static [Field]),
}

/// A configuration type whose fields `admin.config.show` classifies.
///
/// Each implementation's table opens with a pattern over `Self` that names every field and asserts
/// each field's type through a second reference, so a field added fails to compile there (E0027)
/// and so does a field whose type no longer matches its assertion (E0308). Nothing checks that
/// each named field has a row: a field without one has its value masked and its key shown.
pub trait Disclose {
    const FIELDS: &'static [Field];
}
