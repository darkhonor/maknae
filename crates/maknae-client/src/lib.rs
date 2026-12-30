#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod fixed;

pub use fixed::{FixedText, Full};
