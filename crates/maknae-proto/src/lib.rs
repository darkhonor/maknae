//! maknae-proto — kernel decision request/response, THE versioned contract.
mod board;
mod bytes;
pub mod component;
mod control;
mod conversation;
pub mod desired;
mod disclose;
mod egress_frame;
mod egress_order;
mod error;
pub mod forms;
mod frame;
mod host;
pub mod launch;
pub mod launch_wire;
mod mutation;
mod proxy_frame;
mod reach;
pub mod run_order;
mod sealed;
mod task;
pub mod tool;
mod wire;
pub use board::*;
pub use bytes::Bytes;
pub use control::*;
pub use conversation::*;
pub use disclose::{Decision, Disclose, Field};
pub use egress_frame::*;
pub use egress_order::*;
pub use error::*;
pub use frame::*;
pub use host::{host_port, server_is_acceptable, SERVER_MAX_BYTES};
pub use launch::{InvocationId, LaunchSeq, LauncherId};
pub use mutation::*;
pub use proxy_frame::*;
pub use reach::*;
pub use sealed::{
    ForgeTokens, SealedCredentialBytes, SealedForgeToken, SealedKey, FORGE_NONCE_HEX_LEN,
    FORGE_TOKENS_MAX, SEALED_KEY_MAX_BYTES, SEALED_KEY_MIN_BYTES,
};
pub use task::*;
pub use tool::{Argv, KernelTool, SlotValue, ToolCall};
pub use wire::*;

#[cfg(test)]
mod testutil;
