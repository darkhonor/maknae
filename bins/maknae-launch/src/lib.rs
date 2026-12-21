//! The per-uid launch helper (#806). Linux only: on macOS the binary refuses to start.
#[cfg(target_os = "linux")]
pub mod boot;
#[cfg(test)]
mod fixture;
#[cfg(target_os = "linux")]
pub mod notify;
#[cfg(target_os = "linux")]
pub mod ordered;
pub mod podman;
pub mod relay;
#[cfg(target_os = "linux")]
pub mod serve;
#[cfg(target_os = "linux")]
pub mod start;
pub mod target;

#[cfg(target_os = "linux")]
pub use podman::layout::{
    relay_context, AudienceTrees, LaunchLayout, Relays, RootfulLayout, RootlessLayout, SocketLabel,
    LAUNCHES_CGROUP, RUNNER_LEAF,
};
#[cfg(target_os = "linux")]
pub use podman::target::Podman;
