//! The runtime loop's I/O half (#470). Untrusted by design (ADR-0023): it asks
//! the kernel for everything and decides nothing; the decisions are in
//! `maknae-agent`. `maknaed` never links this crate.
pub mod agent;
pub mod catalog;
pub mod control;
pub mod helper;
pub mod keys;
pub mod launch;
pub mod mutation;
pub mod ordered;
pub mod outcome;
pub mod own_credentials;
pub mod plane;
pub mod reconnect;
pub mod send;
#[cfg(any(test, feature = "test-support"))]
pub mod stand_in;
pub mod task;
pub mod tasker;
pub mod web;
pub mod workdir;

#[cfg(test)]
mod testutil;
#[cfg(test)]
mod web_testing;
