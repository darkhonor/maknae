#![cfg(unix)]

mod flags;

mod mem;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod reply;

mod term;

mod wipe;

#[cfg(target_os = "linux")]
pub mod confine;

#[cfg(target_os = "linux")]
mod inherit;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
mod peersec;

#[cfg(target_os = "linux")]
mod spawn;

pub use flags::is_append_only;
pub use mem::{lock_bytes, unlock_range};
pub use term::window_size;
pub use wipe::WipeOnFree;

#[cfg(target_os = "macos")]
pub use macos::full_path;

#[cfg(target_os = "linux")]
pub use peersec::{peer_security_context, PEERSEC_MAX};

#[cfg(target_os = "linux")]
pub use inherit::inherited_fifo;

#[cfg(target_os = "linux")]
pub use spawn::{join_cgroup_before_exec, pass_as_descriptor_3};
