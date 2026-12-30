#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod fixed;
mod text;
mod unbound;

pub use fixed::{FixedText, Full};
pub use text::{Escaper, Flow, Untrusted};
pub use unbound::{Reason, Repo, Subject, Unbound};
