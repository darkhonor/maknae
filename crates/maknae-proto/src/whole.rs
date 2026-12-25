//! Wire views, encoded whole (#290).

/// A wire view, encoded whole: every field ships.
///
/// Each implementation is a pattern over `Self` that names every field and asserts each field's
/// type through a second reference, with every nested view passed to [`released`], so a nested
/// view type must implement `Whole` too. There is no per-field decision to record. The compiler
/// checks the pattern against the type; that an implementation has the pattern is review's job.
pub trait Whole {
    const FIELDS: ();
}

impl<T: Whole> Whole for Vec<T> {
    const FIELDS: () = ();
}

impl<T: Whole> Whole for Option<T> {
    const FIELDS: () = ();
}

/// A value of a type that is sent whole.
pub(crate) const fn released<T: Whole>(_: &T) {}
