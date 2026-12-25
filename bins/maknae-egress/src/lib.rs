//! The egress deputy's modules (#240a), a library so a test can link the real frame loop and
//! control endpoint (#875). `main.rs` is the daemon.
pub mod capacity;
pub mod control;
pub mod listen;
pub mod minting;
pub mod opener;
pub mod reach;
pub mod serve;
#[cfg(test)]
mod test_frames;
pub mod turns;
